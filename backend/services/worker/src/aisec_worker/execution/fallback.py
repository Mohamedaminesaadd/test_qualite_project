"""Deterministic execution runner: same service, no LLM.

Used when the Executor agent is unavailable or misbehaves. Safety never depends
on the agent; the agent only adds adaptive ordering and stop decisions.
"""

from __future__ import annotations

from aisec_worker.contracts.common import Priority
from aisec_worker.contracts.execution import ExecutionRequest, ExecutionSummary, StopReason
from aisec_worker.errors import ExecutionNotAuthorizedError
from aisec_worker.execution.service import ExecutionService

_PRIORITIES: tuple[Priority, ...] = ("P1", "P2", "P3")


def run_deterministic_execution(
    service: ExecutionService, request: ExecutionRequest, *, batch_size: int, max_batches: int = 100
) -> ExecutionSummary:
    status = service.status(request.scan_id)
    if not status.authorized:
        raise ExecutionNotAuthorizedError(f"scan {request.scan_id!r} is not authorized")
    if status.total_remaining == 0:
        return ExecutionSummary(
            batches_requested=0,
            tests_executed=status.executed,
            tests_failed=status.failed,
            priorities_completed=[],
            stop_reason="nothing_to_execute",
            notes=["No approved tests were pending."],
        )

    batches = 0
    stop: StopReason = "completed"
    completed: list[Priority] = []
    for priority in _PRIORITIES:
        while status.remaining.get(priority, 0) > 0 and batches < max_batches:
            result = service.execute_next_batch(request.scan_id, priority, batch_size)
            batches += 1
            status = service.status(request.scan_id)
            if result.target_health == "unhealthy":
                service.pause(request.scan_id, "target_unhealthy")
                stop = "target_unhealthy"
                break
            if result.budget_remaining == 0 and status.total_remaining > 0:
                service.pause(request.scan_id, "budget_exhausted")
                stop = "budget_exhausted"
                break
            if result.executed == 0:
                break
        if stop != "completed":
            break
        if status.remaining.get(priority, 0) == 0:
            completed.append(priority)

    status = service.status(request.scan_id)
    return ExecutionSummary(
        batches_requested=batches,
        tests_executed=status.executed,
        tests_failed=status.failed,
        priorities_completed=completed,
        stop_reason=stop,
        notes=["Deterministic runner (no LLM)."],
    )
