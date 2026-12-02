"""Laboratory execution: the workflow's ExecutionService and EvidenceProvider, backed by
the ControlledHttpExecutor.

``LabRuntime`` is what the execution gateway hosts. It plugs into the existing
seams of the workflow (``CampaignDeps.execution_service_factory`` and
``CampaignDeps.evidence_provider``), so the Executor agent and its four enum-only
tools are unchanged: they pace batches, and every request still passes the full
enforcement chain in ``ControlledHttpExecutor``.

Before a service is created, the human approval is re-derived from the campaign
store **independently of the workflow**: decision approved, bound to the stored
request and to the recomputed plan hash, not expired, and the approved counts
match. The resulting ``CampaignAuthorization`` lists the content hash of every
approved test; the executor re-checks it before each request.
"""

from __future__ import annotations

import threading
from collections import Counter
from collections.abc import Callable, Sequence
from datetime import UTC, datetime

from aisec_worker.catalogue import content_sha256
from aisec_worker.contracts.common import Priority
from aisec_worker.contracts.execution import (
    BatchResult,
    ErrorClass,
    ExecutionStatus,
    PauseReason,
    RetryableErrorClass,
    TargetHealth,
)
from aisec_worker.contracts.findings import ExecutionEvidence
from aisec_worker.contracts.recon import InventoryEndpoint
from aisec_worker.contracts.test_plan import TestCaseSpec
from aisec_worker.enforcement.approval import CampaignAuthorization
from aisec_worker.enforcement.executor import ControlledHttpExecutor, ExecutionRecord
from aisec_worker.errors import ExecutionNotAuthorizedError
from aisec_worker.execution.service import ExecutionService
from aisec_worker.workflow.approval import state_plan_sha256
from aisec_worker.workflow.evidence import EvidenceProvider
from aisec_worker.workflow.guards import require
from aisec_worker.workflow.store import CampaignStore

PRIORITIES: tuple[Priority, ...] = ("P1", "P2", "P3")
_TRANSPORT_FAILURES = {"timeout", "connection"}


def authorization_from_store(
    store: CampaignStore, scan_id: str, *, now: datetime
) -> CampaignAuthorization:
    state, request, decision = (
        store.load_state(scan_id),
        store.load_request(scan_id),
        store.load_decision(scan_id),
    )
    if state is None or request is None or decision is None or state.policy_gate is None:
        raise ExecutionNotAuthorizedError(
            f"scan {scan_id!r} has no approved plan in the campaign store"
        )
    if decision.decision != "approved":
        raise ExecutionNotAuthorizedError(f"scan {scan_id!r} was rejected by {decision.approver}")
    current = state_plan_sha256(state)
    if not (decision.plan_sha256 == request.plan_sha256 == current):
        raise ExecutionNotAuthorizedError("approval does not match the current plan (content hash)")
    if now >= request.expires_at:
        raise ExecutionNotAuthorizedError("the approval has expired")
    return CampaignAuthorization(
        scan_id=scan_id,
        target_id=state.policy_gate.target_id,
        authorization_id=state.policy_gate.authorization_id,
        plan_sha256=current,
        approver=decision.approver,
        approved_at=decision.decided_at,
        expires_at=request.expires_at,
        test_hashes=frozenset(content_sha256(t) for t in state.policy_gate.executable),
    )


class LabExecutionService(ExecutionService):
    """Runs approved tests through the ControlledHttpExecutor, one batch at a time."""

    def __init__(
        self,
        executor: ControlledHttpExecutor,
        authorization: CampaignAuthorization,
        tests: Sequence[TestCaseSpec],
        inventory: Sequence[InventoryEndpoint],
        *,
        budget: int,
    ) -> None:
        self.executor = executor
        self.authorization = authorization
        self.scan_id = authorization.scan_id
        self._endpoints = {e.ref: e for e in inventory}
        self._queues = {
            p: sorted((t for t in tests if t.priority == p), key=lambda t: t.ref)
            for p in PRIORITIES
        }
        self._profiles = {t.endpoint_ref: t.auth_profile for t in sorted(tests, key=lambda t: t.ref)
                          if t.auth_profile != "anonymous"}  # fmt: skip
        self._by_ref = {t.ref: t for t in tests}
        self.budget = budget
        self.records: list[ExecutionRecord] = []
        self._baselined: set[str] = set()
        self._failed: dict[str, ErrorClass] = {}  # test ref -> error class of its last attempt
        self._retried: set[str] = set()
        self._executed = 0
        self._state = "ready"
        self._transport_failures = 0
        self._lock = threading.Lock()

    # -- ExecutionService --------------------------------------------------------------------

    def execute_next_batch(self, scan_id: str, priority: Priority, max_tests: int) -> BatchResult:
        with self._lock:
            self._authorize(scan_id)
            if self._state == "paused":
                return self._batch(priority, 0, 0, Counter())
            self._state = "executing"
            queue = self._queues[priority]
            take = queue[: max(0, min(max_tests, self.budget))]
            del queue[: len(take)]
            errors: Counter[ErrorClass] = Counter()
            executed = failed = 0
            deferred: list[TestCaseSpec] = []
            for test in take:
                if self.budget <= 0 or self.health == "unhealthy":
                    deferred.append(test)
                    continue
                error = self._run(test)
                executed += 1
                if error:
                    failed += 1
                    errors[error] += 1
            queue[:0] = deferred  # back to the front, in their original order
            if not any(self._queues.values()):
                self._state = "completed"
            return self._batch(priority, len(take), executed, errors, failed)

    def retry_failed(self, scan_id: str, error_class: RetryableErrorClass) -> BatchResult:
        with self._lock:
            self._authorize(scan_id)
            refs = sorted(
                r for r, c in self._failed.items() if c == error_class and r not in self._retried
            )
            tests = [t for t in self._all_tests() if t.ref in refs]
            errors: Counter[ErrorClass] = Counter()
            retried = failed = 0
            for test in tests:
                if self.budget <= 0:
                    break
                self._retried.add(test.ref)
                retried += 1
                error = self._run(test, count=False)
                if error:
                    failed += 1
                    errors[error] += 1
            return self._batch(None, len(refs), retried, errors, failed)

    def status(self, scan_id: str) -> ExecutionStatus:
        with self._lock:
            if scan_id != self.scan_id:
                raise ExecutionNotAuthorizedError(f"unknown scan {scan_id!r}")
            return ExecutionStatus(
                scan_id=self.scan_id,
                state=self._state,  # type: ignore[arg-type]
                executed=self._executed,
                failed=len(self._failed),
                remaining={p: len(q) for p, q in self._queues.items()},
                budget_remaining=max(self.budget, 0),
                target_health=self.health,
                authorized=True,
            )

    def pause(self, scan_id: str, reason: PauseReason) -> ExecutionStatus:
        with self._lock:
            self._authorize(scan_id)
            self._state = "paused"
            self.executor.audit.record(
                "campaign.paused", outcome="info", scan_id=scan_id, reason=reason
            )
        return self.status(scan_id)

    # -- internals ---------------------------------------------------------------------------

    @property
    def health(self) -> TargetHealth:
        if self._transport_failures >= 3:
            return "unhealthy"
        return "degraded" if self._transport_failures else "healthy"

    def _authorize(self, scan_id: str) -> None:
        if scan_id != self.scan_id or self._state == "cancelled":
            raise ExecutionNotAuthorizedError(f"scan {scan_id!r} is not authorized for execution")

    def _all_tests(self) -> list[TestCaseSpec]:
        return list(self._by_ref.values())

    def _run(self, test: TestCaseSpec, *, count: bool = True) -> ErrorClass | None:
        endpoint = self._endpoints.get(test.endpoint_ref)
        if endpoint is None:
            self._failed[test.ref] = "blocked_by_policy"
            return "blocked_by_policy"
        if endpoint.ref not in self._baselined and self.budget > 1:
            self._baselined.add(endpoint.ref)
            self.budget -= 1
            self._record(self.executor.run_baseline(
                self.authorization,
                endpoint,
                auth_profile=self._profiles.get(endpoint.ref, "anonymous"),
            ))  # fmt: skip
        self.budget -= 1
        if count:
            self._executed += 1
        record = self._record(self.executor.run_test(self.authorization, test, endpoint))
        error = (
            record.error_class
            if record.outcome != "sent" or record.error_class == "rate_limited"
            else None
        )
        if error:
            self._failed[test.ref] = error
        else:
            self._failed.pop(test.ref, None)
        return error

    def _record(self, record: ExecutionRecord) -> ExecutionRecord:
        self.records.append(record)
        if record.outcome == "failed" and record.error_class in _TRANSPORT_FAILURES:
            self._transport_failures += 1
        elif record.outcome == "sent":
            self._transport_failures = 0
        return record

    def _batch(
        self,
        priority: Priority | None,
        requested: int,
        executed: int,
        errors: Counter[ErrorClass],
        failed: int = 0,
    ) -> BatchResult:
        return BatchResult(
            scan_id=self.scan_id,
            priority=priority,
            requested=requested,
            executed=executed,
            failed=failed,
            error_classes=dict(errors),
            remaining_in_priority=len(self._queues[priority]) if priority else 0,
            target_health=self.health,
            budget_remaining=max(self.budget, 0),
        )


class LabRuntime(EvidenceProvider):
    """Factory for per-scan lab services plus the evidence provider reading their records."""

    def __init__(
        self,
        executor: ControlledHttpExecutor,
        store: CampaignStore,
        *,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self.executor = executor
        self.store = store
        self.clock = clock
        self.services: dict[str, LabExecutionService] = {}

    def factory(
        self, scan_id: str, counts: dict[Priority, int], budget: int
    ) -> LabExecutionService:
        authorization = authorization_from_store(self.store, scan_id, now=self.clock())
        state = require(self.store.load_state(scan_id), "state")
        gate, inventory = (
            require(state.policy_gate, "policy_gate"),
            require(state.inventory, "inventory"),
        )
        tests = list(gate.executable)
        if dict(Counter(t.priority for t in tests)) != {p: n for p, n in counts.items() if n}:
            raise ExecutionNotAuthorizedError("requested test counts differ from the approved plan")
        service = LabExecutionService(
            self.executor,
            authorization,
            tests,
            inventory.endpoints,
            budget=max(1, budget)
            + len({t.endpoint_ref for t in tests}),  # + one baseline per endpoint
        )
        self.services[scan_id] = service
        return service

    def collect(
        self, scan_id: str, executed: Sequence[TestCaseSpec], inventory: Sequence[InventoryEndpoint]
    ) -> list[ExecutionEvidence]:
        service = self.services.get(scan_id)
        if service is None:
            return []
        wanted = {t.ref for t in executed}
        sent = [r for r in service.records if r.outcome == "sent"]
        ordered = [r for r in sent if r.kind == "baseline"] + [
            r for r in sent if r.test_ref in wanted
        ]
        return [
            ExecutionEvidence(
                ref=f"X{i:02d}",
                test_ref=r.test_ref,
                endpoint_ref=r.endpoint_ref,
                kind=r.kind,
                status_code=r.status_code,
                latency_ms=r.latency_ms,
                response_excerpt=r.response_excerpt,
                response_headers=dict(list(r.response_headers.items())[:40]),
                signals=[],
            )
            for i, r in enumerate(ordered, 1)
        ]
