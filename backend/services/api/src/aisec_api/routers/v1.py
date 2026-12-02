"""REST API v1: targets, specifications, scans (the multi-agent workflow), reports, audit."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, Request, Response
from fastapi.responses import PlainTextResponse
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from aisec_api.db.models import AuditLog, Role, ScanStatus
from aisec_api.deps import RequestContext, context, require, session
from aisec_api.schemas import (
    AgentExecutionOut,
    ApprovalIn,
    AuditLogOut,
    FindingsOut,
    ReportOut,
    ScanCreate,
    ScanList,
    ScanOut,
    SpecificationImport,
    SpecificationOut,
    TargetCreate,
    TargetOut,
)
from aisec_api.security import audit
from aisec_api.security.auth import Principal
from aisec_api.services import scans as scan_service
from aisec_api.services import specifications as spec_service
from aisec_api.services import targets as target_service

router = APIRouter(prefix="/api/v1")

Session = Annotated[AsyncSession, Depends(session)]
Ctx = Annotated[RequestContext, Depends(context)]
Viewer = Annotated[Principal, Depends(require(Role.VIEWER))]
Analyst = Annotated[Principal, Depends(require(Role.ANALYST))]
Approver = Annotated[Principal, Depends(require(Role.APPROVER))]
Admin = Annotated[Principal, Depends(require(Role.ADMIN))]


async def _audit(
    s: AsyncSession,
    who: Principal,
    ctx: RequestContext,
    action: str,
    rtype: str,
    rid: str,
    **details: Any,
) -> None:
    await audit.record(
        s,
        actor=who.username,
        actor_role=who.role.value,
        action=action,
        resource_type=rtype,
        resource_id=rid,
        client_ip=ctx.client_ip,
        request_id=ctx.request_id,
        details=details,
    )


# -- targets -----------------------------------------------------------------------------------


@router.get("/targets", response_model=list[TargetOut])
async def list_targets(s: Session, _: Viewer) -> list[TargetOut]:
    return await target_service.list_targets(s)


@router.post("/targets", response_model=TargetOut, status_code=201)
async def create_target(
    body: TargetCreate, request: Request, s: Session, who: Admin, ctx: Ctx
) -> TargetOut:
    target = await target_service.create_target(
        s, body, actor=who.username, registry_path=request.app.state.registry_path
    )
    await _audit(
        s,
        who,
        ctx,
        "target.created",
        "target",
        target.target_id,
        base_url=target.base_url,
        valid_until=target.authorized_until.isoformat(),
    )
    await s.commit()
    return target_service.to_out(target)


# -- specifications ----------------------------------------------------------------------------


@router.post("/specifications/import", response_model=SpecificationOut, status_code=201)
async def import_specification(
    body: SpecificationImport,
    request: Request,
    response: Response,
    s: Session,
    who: Analyst,
    ctx: Ctx,
) -> SpecificationOut:
    spec, target, created = await spec_service.import_specification(
        s, body, actor=who.username, max_bytes=request.app.state.api_settings.spec_max_bytes
    )
    if created:
        await _audit(
            s,
            who,
            ctx,
            "specification.imported",
            "specification",
            str(spec.id),
            target_id=target.target_id,
            sha256=spec.sha256,
            operations=spec.operation_count,
        )
    else:
        response.status_code = 200  # identical content was already imported for this target
    await s.commit()
    return spec_service.to_out(spec, target.target_id, created=created)


# -- scans -------------------------------------------------------------------------------------


@router.post("/scans", response_model=ScanOut, status_code=202)
async def create_scan(
    body: ScanCreate, response: Response, s: Session, who: Analyst, ctx: Ctx
) -> ScanOut:
    scan = await scan_service.create_scan(s, body, actor=who)
    await _audit(
        s,
        who,
        ctx,
        "scan.created",
        "scan",
        scan.scan_id,
        target_id=body.target_id,
        specification_id=body.specification_id,
        options=body.options.model_dump(),
    )
    await s.commit()
    response.headers["Location"] = f"/api/v1/scans/{scan.scan_id}"
    return await scan_service.to_out(s, scan)


@router.get("/scans", response_model=ScanList)
async def list_scans(
    s: Session,
    _: Viewer,
    status: ScanStatus | None = None,
    target_id: str | None = Query(default=None, max_length=64),
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> ScanList:
    return await scan_service.list_scans(
        s, status=status, target_id=target_id, limit=limit, offset=offset
    )


@router.get("/scans/{scan_id}", response_model=ScanOut)
async def get_scan(scan_id: str, s: Session, _: Viewer) -> ScanOut:
    return await scan_service.to_out(s, await scan_service.get_scan(s, scan_id))


@router.get("/scans/{scan_id}/agents", response_model=list[AgentExecutionOut])
async def scan_agents(
    scan_id: str, s: Session, _: Viewer, include_output: bool = False
) -> list[AgentExecutionOut]:
    return await scan_service.agents(s, scan_id, include_output=include_output)


@router.get("/scans/{scan_id}/findings", response_model=FindingsOut)
async def scan_findings(scan_id: str, s: Session, _: Viewer) -> FindingsOut:
    return await scan_service.findings(s, scan_id)


@router.post("/scans/{scan_id}/approval", response_model=ScanOut)
async def approve_scan(
    scan_id: str, body: ApprovalIn, request: Request, s: Session, who: Approver, ctx: Ctx
) -> ScanOut:
    scan = await scan_service.decide(
        s,
        scan_id,
        body,
        actor=who,
        separate_approver=request.app.state.api_settings.require_separate_approver,
    )
    await _audit(
        s,
        who,
        ctx,
        f"scan.{body.decision}",
        "scan",
        scan_id,
        plan_sha256=body.plan_sha256[:16],
        comment=body.comment,
    )
    await s.commit()
    return await scan_service.to_out(s, scan)


@router.post("/scans/{scan_id}/cancel", response_model=ScanOut, status_code=202)
async def cancel_scan(scan_id: str, s: Session, who: Analyst, ctx: Ctx) -> ScanOut:
    scan = await scan_service.cancel(s, scan_id, actor=who)
    await _audit(s, who, ctx, "scan.cancel_requested", "scan", scan_id, status=scan.status.value)
    await s.commit()
    return await scan_service.to_out(s, scan)


# -- reports -----------------------------------------------------------------------------------


@router.get("/reports/{scan_id}", response_model=ReportOut)
async def get_report(
    scan_id: str,
    s: Session,
    _: Viewer,
    format: str = Query(default="json", pattern="^(json|markdown)$"),
):  # type: ignore[no-untyped-def]
    report = await scan_service.report(s, scan_id)
    if format == "markdown":
        return PlainTextResponse(report.markdown, media_type="text/markdown; charset=utf-8")
    return report


# -- audit -------------------------------------------------------------------------------------


@router.get("/audit-logs", response_model=list[AuditLogOut])
async def audit_logs(
    s: Session,
    _: Admin,
    action: str | None = Query(default=None, max_length=64),
    resource_id: str | None = Query(default=None, max_length=100),
    limit: int = Query(default=100, ge=1, le=500),
) -> list[AuditLogOut]:
    query = select(AuditLog).order_by(AuditLog.id.desc()).limit(limit)
    if action:
        query = query.where(AuditLog.action == action)
    if resource_id:
        query = query.where(AuditLog.resource_id == resource_id)
    return [AuditLogOut.model_validate(r) for r in await s.scalars(query)]


@router.get("/audit-logs/verify")
async def verify_audit(s: Session, _: Admin) -> dict[str, Any]:
    ok, rows, message = await audit.verify(s)
    return {"ok": ok, "rows": rows, "message": message}
