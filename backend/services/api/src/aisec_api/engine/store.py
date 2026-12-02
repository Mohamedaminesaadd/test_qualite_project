"""SqlCampaignStore: the workflow's CampaignStore on PostgreSQL, plus projections.

The workflow saves its typed ``ScanState`` after every stage. This store keeps that state
on the ``security_scans`` row (so a campaign survives the approval pause and process
restarts) and projects each artefact, once it exists, into its own table: test scenarios
(with their validation and policy outcome), test results, evidence, vulnerabilities, the
report and the ZAP comparison. Text from targets and agents is redacted before storage.
"""

from __future__ import annotations

from collections.abc import Callable
from contextlib import AbstractContextManager

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from aisec_api.db.models import (
    TERMINAL_STATUSES,
    Evidence,
    ScanStatus,
    SecurityReport,
    SecurityScan,
    SecurityTestResult,
    TestScenario,
    Vulnerability,
)
from aisec_api.redaction import redact_json, redact_text
from aisec_api.services.comparison import compare_scan
from aisec_worker.catalogue import content_sha256
from aisec_worker.workflow.contracts import ApprovalDecision, ApprovalRequest, ScanPhase, ScanState
from aisec_worker.workflow.store import CampaignStore

SessionFactory = Callable[[], AbstractContextManager[Session]]

PHASE_STATUS: dict[ScanPhase, ScanStatus] = {
    ScanPhase.CREATED: ScanStatus.RUNNING,
    ScanPhase.PLANNING: ScanStatus.RUNNING,
    ScanPhase.EXECUTING: ScanStatus.RUNNING,
    ScanPhase.AWAITING_APPROVAL: ScanStatus.WAITING_FOR_APPROVAL,
    ScanPhase.NOTHING_TO_EXECUTE: ScanStatus.COMPLETED,
    ScanPhase.COMPLETED: ScanStatus.COMPLETED,
    ScanPhase.REJECTED: ScanStatus.CANCELLED,
    ScanPhase.FAILED: ScanStatus.FAILED,
}


class SqlCampaignStore(CampaignStore):
    def __init__(self, sessions: SessionFactory) -> None:
        self.sessions = sessions

    def _scan(self, session: Session, scan_id: str) -> SecurityScan:
        scan = session.scalar(select(SecurityScan).where(SecurityScan.scan_id == scan_id))
        if scan is None:
            raise LookupError(f"unknown scan {scan_id}")
        return scan

    # -- CampaignStore -----------------------------------------------------------------------

    def save_state(self, state: ScanState) -> None:
        with self.sessions() as session:
            scan = self._scan(session, state.scan_id)
            scan.state = state.model_dump(mode="json")
            scan.phase = state.phase.value
            status = PHASE_STATUS[state.phase]
            # Only non-terminal transitions here. COMPLETED / FAILED / CANCELLED are set once,
            # by the worker (which knows about cancellation and error codes) or by the API.
            if scan.status not in TERMINAL_STATUSES and status not in TERMINAL_STATUSES:
                scan.status = status
            if state.error:
                scan.error_message = redact_text(state.error, 2000)
            project(session, scan, state)
            session.commit()

    def load_state(self, scan_id: str) -> ScanState | None:
        with self.sessions() as session:
            scan = self._scan(session, scan_id)
            return ScanState.model_validate(scan.state) if scan.state else None

    def save_request(self, request: ApprovalRequest) -> None:
        with self.sessions() as session:
            scan = self._scan(session, request.scan_id)
            scan.approval_request = request.model_dump(mode="json")
            scan.plan_sha256 = request.plan_sha256
            session.commit()

    def load_request(self, scan_id: str) -> ApprovalRequest | None:
        with self.sessions() as session:
            scan = self._scan(session, scan_id)
            return (
                ApprovalRequest.model_validate(scan.approval_request)
                if scan.approval_request
                else None
            )

    def save_decision(self, decision: ApprovalDecision) -> None:
        with self.sessions() as session:
            scan = self._scan(session, decision.scan_id)
            scan.approval_decision = decision.model_dump(mode="json")
            scan.approved_by = decision.approver
            scan.decided_at = decision.decided_at
            session.commit()

    def load_decision(self, scan_id: str) -> ApprovalDecision | None:
        with self.sessions() as session:
            scan = self._scan(session, scan_id)
            return (
                ApprovalDecision.model_validate(scan.approval_decision)
                if scan.approval_decision
                else None
            )


# -- projections ----------------------------------------------------------------------------


def _count(session: Session, model: type, scan_pk: int) -> int:
    return int(
        session.scalar(select(func.count()).select_from(model).where(model.scan_pk == scan_pk)) or 0
    )


def project(session: Session, scan: SecurityScan, state: ScanState) -> None:
    if state.scenarios is not None:
        _project_scenarios(session, scan, state)
    if state.execution is not None and _count(session, Evidence, scan.id) == 0:
        _project_execution(session, scan, state)
    if state.findings is not None and _count(session, Vulnerability, scan.id) == 0:
        _project_findings(session, scan, state)
    if state.report is not None and _count(session, SecurityReport, scan.id) == 0:
        report = state.report
        session.add(
            SecurityReport(
                scan_pk=scan.id,
                title=report.report_title[:200],
                target_name=report.target_name[:200],
                markdown=redact_text(report.markdown, 500_000),
                narrative=redact_json(report.narrative.model_dump(mode="json")),
                metrics=report.metrics.model_dump(mode="json"),
                generated_at=report.generated_at,
            )
        )
        session.flush()
        compare_scan(session, scan)


def _project_scenarios(session: Session, scan: SecurityScan, state: ScanState) -> None:
    existing = {
        s.ref: s
        for s in session.scalars(select(TestScenario).where(TestScenario.scan_pk == scan.id))
    }
    decisions = {d.test_ref: d for d in (state.validated.decisions if state.validated else [])}
    policy = {d.test_ref: d for d in (state.policy_gate.decisions if state.policy_gate else [])}
    executable = {t.ref for t in (state.policy_gate.executable if state.policy_gate else [])}
    for test in state.scenarios.test_cases:  # type: ignore[union-attr]
        row = existing.get(test.ref)
        if row is None:
            row = TestScenario(
                scan_pk=scan.id,
                ref=test.ref,
                endpoint_ref=test.endpoint_ref,
                category=test.category.code,
                technique_id=test.technique_id,
                auth_profile=test.auth_profile,
                priority=test.priority,
                mutations=redact_json([m.model_dump(mode="json") for m in test.mutations]),
                detectors=list(test.detectors),
                expected_secure_behavior=redact_text(test.expected_secure_behavior, 2000),
                rationale=redact_text(test.rationale, 2000),
                content_sha256=content_sha256(test),
                validation_status="pending",
                rule_ids=[],
            )
            session.add(row)
        decision = decisions.get(test.ref)
        if decision is not None:
            row.validation_status = decision.status
            rules = set(decision.catalogue.rule_ids)
            if test.ref in policy:
                rules |= {v.rule_id for v in policy[test.ref].violations}
            row.rule_ids = sorted(rules)
        row.executable = test.ref in executable


def _project_execution(session: Session, scan: SecurityScan, state: ScanState) -> None:
    execution = state.execution
    assert execution is not None
    scenarios = {
        s.ref: s.id
        for s in session.scalars(select(TestScenario).where(TestScenario.scan_pk == scan.id))
    }
    by_test = {}
    for item in execution.evidence:
        session.add(
            Evidence(
                scan_pk=scan.id,
                ref=item.ref,
                kind=item.kind,
                test_ref=item.test_ref,
                endpoint_ref=item.endpoint_ref,
                status_code=item.status_code,
                latency_ms=item.latency_ms,
                response_excerpt=redact_text(item.response_excerpt, 4000),
                response_headers=redact_json(dict(item.response_headers)),
                signals=[s.model_dump(mode="json") for s in item.signals],
            )
        )
        if item.kind == "test" and item.test_ref:
            by_test[item.test_ref] = item
    for ref in execution.executed_refs:
        item = by_test.get(ref)
        session.add(
            SecurityTestResult(
                scan_pk=scan.id,
                scenario_id=scenarios.get(ref),
                test_ref=ref,
                endpoint_ref=item.endpoint_ref if item else None,
                status_code=item.status_code if item else None,
                latency_ms=item.latency_ms if item else None,
                signals=[s.model_dump(mode="json") for s in item.signals] if item else [],
                evidence_ref=item.ref if item else None,
                simulated=execution.simulated,
            )
        )


def _project_findings(session: Session, scan: SecurityScan, state: ScanState) -> None:
    for verified in state.findings.findings:  # type: ignore[union-attr]
        f = verified.finding
        session.add(
            Vulnerability(
                scan_pk=scan.id,
                ref=f.ref,
                endpoint_ref=f.endpoint_ref,
                method=verified.method,
                path=verified.path[:300],
                category=f.category.code,
                title=redact_text(f.title, 200),
                classification=f.classification,
                severity=f.severity,
                cvss_vector=f.cvss_vector,
                cvss_score=verified.cvss_score,
                strongest_signal=verified.strongest_signal,
                test_refs=list(f.test_refs),
                evidence_refs=list(f.evidence_refs),
                reasoning=redact_text(f.reasoning, 4000),
                remediation=redact_text(f.remediation, 2000),
            )
        )
