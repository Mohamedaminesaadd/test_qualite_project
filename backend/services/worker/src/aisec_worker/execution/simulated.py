"""In-memory execution service for tests and offline demonstrations.

Performs no I/O at all. It models the gateway's observable behaviour: per-
priority queues of approved tests, a request budget, target health, transient
failures, authorization and pause state. That makes the Executor agent and
its tools testable without a gateway or a lab.
"""

from __future__ import annotations

import threading
from collections import Counter
from dataclasses import dataclass, field

from aisec_worker.contracts.common import Priority
from aisec_worker.contracts.execution import (
    BatchResult,
    ErrorClass,
    ExecutionStatus,
    PauseReason,
    RetryableErrorClass,
    TargetHealth,
)
from aisec_worker.errors import ExecutionNotAuthorizedError
from aisec_worker.execution.service import ExecutionService

PRIORITIES: tuple[Priority, ...] = ("P1", "P2", "P3")


@dataclass
class SimulatedExecutionService(ExecutionService):
    scan_id: str
    approved: dict[Priority, int]
    budget: int = 100
    authorized: bool = True
    fail_every: int = 0  # every n-th test fails with `fail_class` (0 = never)
    fail_class: ErrorClass = "timeout"
    health_after: dict[int, TargetHealth] = field(default_factory=dict)  # executed -> health
    calls: list[tuple[str, tuple[object, ...]]] = field(default_factory=list)

    def __post_init__(self) -> None:
        self._lock = threading.Lock()
        self._remaining = {p: int(self.approved.get(p, 0)) for p in PRIORITIES}
        self._executed = 0
        self._failed: Counter[ErrorClass] = Counter()
        self._state = "ready"
        self._health: TargetHealth = "healthy"

    # -- helpers -----------------------------------------------------------------------------

    def _authorize(self, scan_id: str) -> None:
        if scan_id != self.scan_id or not self.authorized or self._state == "cancelled":
            raise ExecutionNotAuthorizedError(f"scan {scan_id!r} is not authorized for execution")

    def _run(self, count: int, priority: Priority | None) -> BatchResult:
        executed = failed = 0
        errors: Counter[ErrorClass] = Counter()
        for _ in range(count):
            if self.budget <= 0 or self._health == "unhealthy":
                break
            self.budget -= 1
            self._executed += 1
            executed += 1
            if self.fail_every and self._executed % self.fail_every == 0:
                failed += 1
                errors[self.fail_class] += 1
            self._health = self.health_after.get(self._executed, self._health)
        self._failed.update(errors)
        if self.total_remaining == 0:
            self._state = "completed"
        return BatchResult(
            scan_id=self.scan_id,
            priority=priority,
            requested=count,
            executed=executed,
            failed=failed,
            error_classes=dict(errors),
            remaining_in_priority=self._remaining[priority] if priority else 0,
            target_health=self._health,
            budget_remaining=self.budget,
        )

    @property
    def total_remaining(self) -> int:
        return sum(self._remaining.values())

    # -- ExecutionService --------------------------------------------------------------------

    def execute_next_batch(self, scan_id: str, priority: Priority, max_tests: int) -> BatchResult:
        with self._lock:
            self.calls.append(("execute_next_batch", (priority, max_tests)))
            self._authorize(scan_id)
            if self._state == "paused":
                return self._run(0, priority)
            self._state = "executing"
            take = min(max_tests, self._remaining[priority], self.budget)
            result = self._run(take, priority)
            self._remaining[priority] -= result.executed
            if self.total_remaining == 0:
                self._state = "completed"
            return result.model_copy(update={"remaining_in_priority": self._remaining[priority]})

    def status(self, scan_id: str) -> ExecutionStatus:
        with self._lock:
            self.calls.append(("status", ()))
            if scan_id != self.scan_id:
                raise ExecutionNotAuthorizedError(f"unknown scan {scan_id!r}")
            return ExecutionStatus(
                scan_id=self.scan_id,
                state=self._state,  # type: ignore[arg-type]
                executed=self._executed,
                failed=sum(self._failed.values()),
                remaining=dict(self._remaining),
                budget_remaining=self.budget,
                target_health=self._health,
                authorized=self.authorized,
            )

    def retry_failed(self, scan_id: str, error_class: RetryableErrorClass) -> BatchResult:
        with self._lock:
            self.calls.append(("retry_failed", (error_class,)))
            self._authorize(scan_id)
            count = self._failed.pop(error_class, 0)
            retried = min(count, self.budget)
            self.budget -= retried
            return BatchResult(
                scan_id=self.scan_id,
                priority=None,
                requested=count,
                executed=retried,
                failed=0,
                error_classes={},
                remaining_in_priority=0,
                target_health=self._health,
                budget_remaining=self.budget,
            )

    def pause(self, scan_id: str, reason: PauseReason) -> ExecutionStatus:
        with self._lock:
            self.calls.append(("pause", (reason,)))
            self._authorize(scan_id)
            self._state = "paused"
        return self.status(scan_id)
