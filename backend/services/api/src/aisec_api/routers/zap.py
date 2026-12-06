"""OWASP ZAP restricted to registered lab targets (docs/LAB.md), persisted in PostgreSQL."""

from __future__ import annotations

import re
import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field, StringConstraints
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.concurrency import run_in_threadpool

from aisec_api.db.models import Role, Target, ZapAlert, ZapScanRun
from aisec_api.deps import RequestContext, context, require, session
from aisec_api.security import audit
from aisec_api.security.auth import Principal
from aisec_api.services.errors import NotFound
from aisec_worker.zap.lab import PassiveScanReport, ZapLabController

router = APIRouter(prefix="/api/v1/zap")
PathItem = Annotated[str, StringConstraints(min_length=1, max_length=300)]
_SCAN_ID = re.compile(r"^[A-Za-z0-9_\-]{1,64}$")

Session = Annotated[AsyncSession, Depends(session)]
Ctx = Annotated[RequestContext, Depends(context)]
Viewer = Annotated[Principal, Depends(require(Role.VIEWER))]
Analyst = Annotated[Principal, Depends(require(Role.ANALYST))]
Admin = Annotated[Principal, Depends(require(Role.ADMIN))]


class PassiveScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    paths: list[PathItem] = Field(min_length=1, max_length=50)
    scan_id: str | None = Field(default=None, pattern=r"^[A-Za-z0-9_\-]{1,64}$")
    fresh_session: bool = Field(
        default=True, description="Start a new ZAP session so alerts come from this run only."
    )


class ActiveScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    approver: str = Field(min_length=2, max_length=100)


def _registered(request: Request, target_id: str) -> str:
    if target_id not in request.app.state.registry:
        raise NotFound(f"target {target_id!r} is not a registered lab target")
    return target_id


async def _with_controller(request: Request, fn: Any) -> Any:
    def run() -> Any:
        controller: ZapLabController = request.app.state.zap_controller()
        try:
            return fn(controller)
        finally:
            controller.close()

    return await run_in_threadpool(run)  # ZAP calls are blocking I/O: off the event loop


@router.get("/health")
async def zap_health(request: Request, _: Viewer) -> dict[str, Any]:
    return await _with_controller(request, lambda c: c.health().model_dump())


@router.get("/targets/{target_id}/status")
async def zap_status(target_id: str, request: Request, _: Viewer) -> dict[str, Any]:
    _registered(request, target_id)
    return await _with_controller(request, lambda c: c.status(target_id).model_dump(mode="json"))


@router.get("/targets/{target_id}/alerts")
async def zap_alerts(target_id: str, request: Request, _: Viewer) -> dict[str, Any]:
    _registered(request, target_id)
    return await _with_controller(request, lambda c: c.alerts(target_id).model_dump(mode="json"))


@router.post("/targets/{target_id}/passive-scan")
async def passive_scan(
    target_id: str, body: PassiveScanRequest, request: Request, s: Session, who: Analyst, ctx: Ctx
) -> dict[str, Any]:
    _registered(request, target_id)
    run_id = body.scan_id or f"zap-{uuid.uuid4().hex[:10]}"
    report: PassiveScanReport = await _with_controller(
        request,
        lambda c: c.passive_scan(
            target_id, body.paths, scan_id=run_id, fresh_session=body.fresh_session
        ),
    )
    target = await s.scalar(select(Target).where(Target.target_id == target_id))
    if target is None:
        raise NotFound(f"target {target_id!r} is not synchronised")
    run = ZapScanRun(
        run_id=run_id
        if not await s.scalar(select(ZapScanRun.id).where(ZapScanRun.run_id == run_id))
        else f"{run_id[:50]}-{uuid.uuid4().hex[:6]}",
        target_pk=target.id,
        started_at=report.started_at,
        finished_at=report.finished_at,
        requested=report.requested,
        sent=report.sent,
        refused=report.refused,
        failed=report.failed,
        report=report.model_dump(mode="json"),
    )
    run.alerts = [
        ZapAlert(target_pk=target.id, **a.model_dump(exclude={"endpoint_ref"}))
        for a in report.alerts.alerts
    ]
    s.add(run)
    await s.flush()
    await audit.record(
        s,
        actor=who.username,
        actor_role=who.role.value,
        action="zap.passive_scan",
        resource_type="target",
        resource_id=target_id,
        client_ip=ctx.client_ip,
        request_id=ctx.request_id,
        details={
            "run_id": run.run_id,
            "sent": report.sent,
            "refused": report.refused,
            "alerts": len(report.alerts.alerts),
        },
    )
    await s.commit()
    return {"run_id": run.run_id, **report.model_dump(mode="json")}


@router.get("/targets/{target_id}/runs")
async def runs(target_id: str, request: Request, s: Session, _: Viewer) -> list[dict[str, Any]]:
    _registered(request, target_id)
    rows = await s.scalars(
        select(ZapScanRun)
        .join(Target)
        .where(Target.target_id == target_id)
        .order_by(ZapScanRun.started_at.desc())
        .limit(50)
    )
    return [
        {
            "run_id": r.run_id,
            "kind": r.kind,
            "started_at": r.started_at,
            "finished_at": r.finished_at,
            "requested": r.requested,
            "sent": r.sent,
            "refused": r.refused,
            "failed": r.failed,
        }
        for r in rows
    ]


@router.get("/targets/{target_id}/runs/{run_id}")
async def run_detail(
    target_id: str, run_id: str, request: Request, s: Session, _: Viewer
) -> dict[str, Any]:
    _registered(request, target_id)
    run = await s.scalar(
        select(ZapScanRun)
        .join(Target)
        .where(Target.target_id == target_id, ZapScanRun.run_id == run_id)
    )
    if run is None:
        raise NotFound(f"no ZAP run {run_id!r} for {target_id}")
    alerts = await s.scalars(
        select(ZapAlert).where(ZapAlert.run_pk == run.id).order_by(ZapAlert.alert_ref)
    )
    return {
        "run_id": run.run_id,
        "target_id": target_id,
        "kind": run.kind,
        "started_at": run.started_at,
        "finished_at": run.finished_at,
        "duration_s": round((run.finished_at - run.started_at).total_seconds(), 2),
        "requested": run.requested,
        "sent": run.sent,
        "refused": run.refused,
        "failed": run.failed,
        "observations": run.report.get("observations", []),
        "alerts": [
            {
                c: getattr(a, c)
                for c in (
                    "alert_ref",
                    "plugin_id",
                    "name",
                    "risk",
                    "confidence",
                    "cwe_id",
                    "wasc_id",
                    "method",
                    "path",
                    "param",
                    "occurrences",
                    "attack_used",
                    "evidence_snippet",
                    "description",
                    "solution",
                )
            }
            for a in alerts
        ],
    }


@router.post("/targets/{target_id}/active-scan")
async def active_scan(
    target_id: str, body: ActiveScanRequest, request: Request, s: Session, who: Admin, ctx: Ctx
) -> dict[str, Any]:
    _registered(request, target_id)

    def run(controller: ZapLabController) -> str:
        guard = request.app.state.active_scan_guard(request.app.state.registry)
        return controller.start_active_scan(guard.authorize(target_id, approver=body.approver))

    try:
        zap_scan_id = await _with_controller(request, run)
    except Exception as exc:
        await audit.record(
            s,
            actor=who.username,
            actor_role=who.role.value,
            action="zap.active_scan",
            resource_type="target",
            resource_id=target_id,
            outcome="denied",
            client_ip=ctx.client_ip,
            request_id=ctx.request_id,
            details={"rule": getattr(exc, "rule", type(exc).__name__)},
        )
        await s.commit()
        raise
    await audit.record(
        s,
        actor=who.username,
        actor_role=who.role.value,
        action="zap.active_scan",
        resource_type="target",
        resource_id=target_id,
        client_ip=ctx.client_ip,
        request_id=ctx.request_id,
        details={"zap_scan_id": zap_scan_id},
    )
    await s.commit()
    return {"zap_scan_id": zap_scan_id}
