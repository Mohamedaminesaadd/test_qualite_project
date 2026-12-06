"""Security scans: creation (queued, non-blocking), status, approval, cancellation, results."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from aisec_api.db.models import (
    TERMINAL_STATUSES,
    AgentExecution,
    ApiSpecification,
    ComparisonResult,
    Evidence,
    JobKind,
    JobStatus,
    ScanJob,
    ScanStatus,
    SecurityReport,
    SecurityScan,
    SecurityTestResult,
    Target,
    TestScenario,
    Vulnerability,
)
from aisec_api.schemas import (
    AgentExecutionOut,
    ApprovalDecisionOut,
    ApprovalIn,
    ApprovalRequestOut,
    ComparisonOut,
    EvidenceOut,
    FindingsOut,
    ReportOut,
    ScanCreate,
    ScanList,
    ScanOut,
    StageOut,
    VulnerabilityOut,
)
from aisec_api.security.auth import Principal
from aisec_api.services.errors import Conflict, Forbidden, NotFound, Unprocessable
from aisec_worker.errors import ExecutionNotAuthorizedError
from aisec_worker.workflow.approval import validate_decision
from aisec_worker.workflow.contracts import ApprovalDecision, ApprovalRequest


def _now() -> datetime:
    return datetime.now(UTC)


async def _scan(session: AsyncSession, scan_id: str, *, lock: bool = False) -> SecurityScan:
    query = (
        select(SecurityScan)
        .options(selectinload(SecurityScan.target))
        .where(SecurityScan.scan_id == scan_id)
    )
    if lock:
        query = query.with_for_update()
    scan = await session.scalar(query)
    if scan is None:
        raise NotFound(f"scan {scan_id!r} not found")
    return scan


async def _counts(session: AsyncSession, scan_pk: int) -> dict[str, int]:
    counts = {}
    for name, model in (
        ("agent_executions", AgentExecution),
        ("test_scenarios", TestScenario),
        ("test_results", SecurityTestResult),
        ("evidence", Evidence),
        ("vulnerabilities", Vulnerability),
    ):
        counts[name] = int(
            await session.scalar(
                select(func.count()).select_from(model).where(model.scan_pk == scan_pk)
            )
            or 0
        )
    return counts


async def to_out(session: AsyncSession, scan: SecurityScan) -> ScanOut:
    state = scan.state or {}
    return ScanOut(
        scan_id=scan.scan_id,
        status=scan.status,
        phase=scan.phase,
        target_id=scan.target.target_id,
        specification_id=scan.specification_id,
        execution_mode=scan.execution_mode,
        options=dict(scan.options),
        created_by=scan.created_by,
        created_at=scan.created_at,
        updated_at=scan.updated_at,
        started_at=scan.started_at,
        finished_at=scan.finished_at,
        cancel_requested=scan.cancel_requested,
        error_code=scan.error_code,
        error_message=scan.error_message,
        approval_request=ApprovalRequestOut.model_validate(scan.approval_request)
        if scan.approval_request
        else None,
        approval_decision=ApprovalDecisionOut.model_validate(scan.approval_decision)
        if scan.approval_decision
        else None,
        stages=[StageOut.model_validate(s) for s in state.get("stages", [])],
        counts=await _counts(session, scan.id),
    )


# -- create, list, get ------------------------------------------------------------------------


async def create_scan(session: AsyncSession, body: ScanCreate, *, actor: Principal) -> SecurityScan:
    target = await session.scalar(select(Target).where(Target.target_id == body.target_id))
    if target is None:
        raise NotFound(f"target {body.target_id!r} is not registered")
    now = _now()
    if not target.active:
        raise Forbidden("the target's authorization is revoked", code="target_not_authorized")
    if not (target.authorized_from <= now < target.authorized_until):
        raise Forbidden(
            "the target's authorization window is not active", code="target_not_authorized"
        )
    spec = await session.get(ApiSpecification, body.specification_id)
    if spec is None or spec.target_pk != target.id:
        raise Unprocessable(
            "the specification does not belong to this target", code="spec_mismatch"
        )
    scan = SecurityScan(
        scan_id=f"scan-{now:%Y%m%d}-{uuid.uuid4().hex[:10]}",
        target_pk=target.id,
        specification_id=spec.id,
        status=ScanStatus.PENDING,
        phase="created",
        execution_mode=target.execution_mode,
        options=body.options.model_dump(),
        created_by=actor.username,
    )
    session.add(scan)
    await session.flush()
    session.add(ScanJob(scan_pk=scan.id, kind=JobKind.PLAN, status=JobStatus.QUEUED))
    await session.flush()
    scan.target = target
    return scan


async def list_scans(
    session: AsyncSession,
    *,
    status: ScanStatus | None,
    target_id: str | None,
    limit: int,
    offset: int,
) -> ScanList:
    query = select(SecurityScan).options(selectinload(SecurityScan.target))
    count = select(func.count()).select_from(SecurityScan)
    if status is not None:
        query, count = (
            query.where(SecurityScan.status == status),
            count.where(SecurityScan.status == status),
        )
    if target_id is not None:
        query = query.join(Target).where(Target.target_id == target_id)
        count = count.join(Target, Target.id == SecurityScan.target_pk).where(
            Target.target_id == target_id
        )
    rows = await session.scalars(
        query.order_by(SecurityScan.created_at.desc()).limit(limit).offset(offset)
    )
    items = [await to_out(session, s) for s in rows]
    return ScanList(
        items=items, total=int(await session.scalar(count) or 0), limit=limit, offset=offset
    )


async def get_scan(session: AsyncSession, scan_id: str) -> SecurityScan:
    return await _scan(session, scan_id)


# -- approval and cancellation ---------------------------------------------------------------


async def decide(
    session: AsyncSession,
    scan_id: str,
    body: ApprovalIn,
    *,
    actor: Principal,
    separate_approver: bool,
) -> SecurityScan:
    scan = await _scan(session, scan_id, lock=True)
    if scan.status is not ScanStatus.WAITING_FOR_APPROVAL or scan.approval_request is None:
        raise Conflict(
            f"scan is {scan.status.value}, not waiting for approval", code="not_awaiting_approval"
        )
    if separate_approver and actor.username == scan.created_by:
        raise Forbidden("the person who started a scan cannot approve it", code="self_approval")
    request = ApprovalRequest.model_validate(scan.approval_request)
    if _now() >= request.expires_at:
        raise Conflict(
            "the approval request has expired; start a new scan", code="approval_expired"
        )
    decision = ApprovalDecision(
        scan_id=scan.scan_id,
        plan_sha256=body.plan_sha256,
        decision=body.decision,
        approver=actor.username,
        decided_at=_now(),
        comment=body.comment,
    )
    try:
        validate_decision(request, decision)  # plan hash binding, human approver
    except ExecutionNotAuthorizedError as exc:
        raise Unprocessable(exc.message, code="approval_invalid") from exc
    scan.approval_decision = decision.model_dump(mode="json")
    scan.approved_by, scan.decided_at = actor.username, decision.decided_at
    if body.decision == "approved":
        scan.status = ScanStatus.PENDING
        session.add(ScanJob(scan_pk=scan.id, kind=JobKind.EXECUTE, status=JobStatus.QUEUED))
    else:
        scan.status, scan.phase, scan.finished_at = ScanStatus.CANCELLED, "rejected", _now()
        scan.error_code = "rejected"
        if scan.state:
            scan.state = {**scan.state, "phase": "rejected", "approval": scan.approval_decision}
    await session.flush()
    return scan


async def cancel(session: AsyncSession, scan_id: str, *, actor: Principal) -> SecurityScan:
    scan = await _scan(session, scan_id, lock=True)
    if scan.status in TERMINAL_STATUSES:
        raise Conflict(f"scan is already {scan.status.value}", code="already_finished")
    if actor.role.value != "admin" and actor.username != scan.created_by:
        raise Forbidden("only the scan's creator or an administrator can cancel it")
    scan.cancel_requested = True
    jobs = await session.scalars(
        select(ScanJob).where(ScanJob.scan_pk == scan.id, ScanJob.status == JobStatus.QUEUED)
    )
    for job in jobs:
        job.status, job.finished_at = JobStatus.CANCELLED, _now()
    if scan.status in (ScanStatus.PENDING, ScanStatus.WAITING_FOR_APPROVAL):
        scan.status, scan.finished_at, scan.error_code = ScanStatus.CANCELLED, _now(), "cancelled"
        scan.phase = "cancelled"
    # RUNNING: the worker stops before the next agent runs and marks it CANCELLED.
    await session.flush()
    return scan


# -- results ---------------------------------------------------------------------------------


async def agents(
    session: AsyncSession, scan_id: str, *, include_output: bool
) -> list[AgentExecutionOut]:
    scan = await _scan(session, scan_id)
    rows = await session.scalars(
        select(AgentExecution).where(AgentExecution.scan_pk == scan.id).order_by(AgentExecution.id)
    )
    out = []
    for row in rows:
        item = AgentExecutionOut.model_validate(row)
        out.append(item if include_output else item.model_copy(update={"output": None}))
    return out


async def findings(session: AsyncSession, scan_id: str) -> FindingsOut:
    scan = await _scan(session, scan_id)
    evidence = {
        e.ref: EvidenceOut.model_validate(e)
        for e in await session.scalars(select(Evidence).where(Evidence.scan_pk == scan.id))
    }
    vulns = await session.scalars(
        select(Vulnerability).where(Vulnerability.scan_pk == scan.id).order_by(Vulnerability.ref)
    )
    items = []
    for v in vulns:
        out = VulnerabilityOut.model_validate(v)
        items.append(
            out.model_copy(
                update={"evidence": [evidence[r] for r in v.evidence_refs if r in evidence]}
            )
        )
    counts = await _counts(session, scan.id)
    return FindingsOut(
        scan_id=scan.scan_id,
        status=scan.status,
        findings=items,
        test_results=counts["test_results"],
        scenarios=counts["test_scenarios"],
    )


async def report(session: AsyncSession, scan_id: str) -> ReportOut:
    scan = await _scan(session, scan_id)
    row = await session.scalar(select(SecurityReport).where(SecurityReport.scan_pk == scan.id))
    if row is None:
        raise NotFound(
            f"no report for scan {scan_id} (status {scan.status.value})", code="no_report"
        )
    comparison = await session.scalar(
        select(ComparisonResult).where(ComparisonResult.scan_pk == scan.id)
    )
    return ReportOut(
        scan_id=scan.scan_id,
        title=row.title,
        target_name=row.target_name,
        generated_at=row.generated_at,
        metrics=dict(row.metrics),
        narrative=dict(row.narrative),
        markdown=row.markdown,
        comparison=ComparisonOut.model_validate(comparison) if comparison else None,
    )


def audit_details(scan: SecurityScan, **extra: Any) -> dict[str, Any]:
    return {"status": scan.status.value, "target_id": scan.target.target_id, **extra}
