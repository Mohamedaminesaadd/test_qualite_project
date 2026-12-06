"""Read endpoints for the user interface, the comparison dashboard and report exports."""

from __future__ import annotations

import json
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import Response
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.concurrency import run_in_threadpool

from aisec_api.db.models import Role
from aisec_api.deps import RequestContext, context, require, session
from aisec_api.reporting import document, pdf
from aisec_api.security import audit
from aisec_api.security.auth import Principal
from aisec_api.services import evaluation, insights

router = APIRouter(prefix="/api/v1")
Session = Annotated[AsyncSession, Depends(session)]
Ctx = Annotated[RequestContext, Depends(context)]
Viewer = Annotated[Principal, Depends(require(Role.VIEWER))]


@router.get("/me")
async def me(who: Viewer, request: Request) -> dict[str, Any]:
    """The caller's identity and what the interface may offer (the API still enforces it)."""
    return {
        "username": who.username,
        "role": who.role.value,
        "can_start_scans": who.has(Role.ANALYST),
        "can_approve": who.has(Role.APPROVER),
        "is_admin": who.has(Role.ADMIN),
        "separate_approver_required": request.app.state.api_settings.require_separate_approver,
    }


@router.get("/dashboard")
async def dashboard(s: Session, _: Viewer) -> dict[str, Any]:
    return await insights.dashboard(s)


@router.get("/agents")
async def agents(_: Viewer) -> list[dict[str, Any]]:
    return insights.agent_catalog()


@router.get("/scans/{scan_id}/workflow")
async def workflow(scan_id: str, s: Session, _: Viewer) -> dict[str, Any]:
    return await insights.workflow(s, scan_id)


@router.get("/scans/{scan_id}/analysis")
async def analysis(scan_id: str, s: Session, _: Viewer) -> dict[str, Any]:
    return await insights.analysis(s, scan_id)


@router.get("/scans/{scan_id}/export")
async def export(scan_id: str, s: Session, _: Viewer) -> dict[str, Any]:
    return await insights.export(s, scan_id)


@router.get("/specifications/{spec_id}")
async def specification(spec_id: int, s: Session, _: Viewer) -> dict[str, Any]:
    return await insights.specification(s, spec_id)


@router.get("/evaluation/ground-truth/{target_id}")
async def ground_truth(target_id: str, request: Request, _: Viewer) -> dict[str, Any]:
    return await evaluation.ground_truth(request.app.state.evaluation_dir, target_id)


@router.get("/evaluation/targets/{target_id}")
async def evaluate_target(
    target_id: str,
    request: Request,
    s: Session,
    _: Viewer,
    scan_id: str | None = Query(default=None, max_length=64),
    zap_run_id: str | None = Query(default=None, max_length=64),
    level: str = Query(default="endpoint", pattern="^(endpoint|parameter)$"),
    verified_only: bool = False,
) -> dict[str, Any]:
    return await evaluation.evaluate_target(
        s,
        request.app.state.evaluation_dir,
        target_id,
        scan_id=scan_id,
        zap_run_id=zap_run_id,
        level=level,
        verified_only=verified_only,
    )


async def _document(
    request: Request, s: AsyncSession, scan_id: str, who: Principal, ctx: RequestContext, fmt: str
) -> dict[str, Any]:
    doc = await document.build(s, scan_id, evaluation_dir=request.app.state.evaluation_dir)
    await audit.record(
        s,
        actor=who.username,
        actor_role=who.role.value,
        action="report.exported",
        resource_type="scan",
        resource_id=scan_id,
        client_ip=ctx.client_ip,
        request_id=ctx.request_id,
        details={"format": fmt},
    )
    await s.commit()
    return doc


@router.get("/reports/{scan_id}/document")
async def report_document(
    scan_id: str, request: Request, s: Session, who: Viewer, ctx: Ctx
) -> Response:
    doc = await _document(request, s, scan_id, who, ctx, "json")
    body = json.dumps(doc, indent=2, default=str).encode()
    return Response(
        body,
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="{scan_id}-report.json"'},
    )


@router.get("/reports/{scan_id}/pdf")
async def report_pdf(scan_id: str, request: Request, s: Session, who: Viewer, ctx: Ctx) -> Response:
    doc = await _document(request, s, scan_id, who, ctx, "pdf")
    content = await run_in_threadpool(pdf.render, doc)  # CPU-bound: off the event loop
    return Response(
        content,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{scan_id}-report.pdf"'},
    )
