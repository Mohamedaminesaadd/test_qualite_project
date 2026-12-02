"""The campaign's stage graph, retry limits and batch execution strategy.

``STAGES`` declares every step: its number in the specified workflow, the
agent that performs it (``None`` = deterministic code), its data dependencies,
its typed output, and its unit of independent work. The Flows follow this
graph (a test asserts that each Flow method listens to a declared
dependency), and ``parallel_unit`` marks where work is independent and can
later run concurrently, by swapping ``SequentialBatchRunner`` for
``ThreadPoolBatchRunner`` or an async runner.

``run_unit`` applies the retry limit to one unit of agent work. Only transient
failures are retried: guardrail exhaustion, schema failures, LLM timeouts and
server errors. Security refusals, invalid input and an unreachable model fail
immediately.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any, Generic, Literal, TypeVar

import structlog

from aisec_worker.contracts.recon import APIInventory
from aisec_worker.errors import (
    AISecError,
    CrewExecutionError,
    LLMServerError,
    LLMTimeoutError,
)
from aisec_worker.logging_setup import get_logger
from aisec_worker.workflow.contracts import (
    ApprovalRequest,
    PolicyGateResult,
    SecurityAssessmentReport,
    SecurityFindings,
    SecurityRiskAssessment,
    TestExecutionResults,
    TestScenarioCollection,
    ValidatedTestCollection,
)

log = get_logger("aisec.workflow")

T = TypeVar("T")
U = TypeVar("U")

RETRYABLE: tuple[type[AISecError], ...] = (CrewExecutionError, LLMTimeoutError, LLMServerError)


@dataclass(frozen=True)
class StageSpec:
    name: str
    step: int
    flow: Literal["planning", "execution"]
    agent: str | None
    depends_on: tuple[str, ...]
    output: type | None
    parallel_unit: Literal["batch", "endpoint"] | None = None


STAGES: tuple[StageSpec, ...] = (
    StageSpec("preflight", 0, "planning", None, (), None),
    StageSpec("reconnaissance", 1, "planning", "recon", ("preflight",), APIInventory, "batch"),
    StageSpec("risk_analysis", 2, "planning", "security_analyst", ("reconnaissance",),
              SecurityRiskAssessment, "batch"),
    StageSpec("test_design", 3, "planning", "test_designer", ("reconnaissance", "risk_analysis"),
              TestScenarioCollection, "batch"),
    StageSpec("payload_validation", 4, "planning", "payload_validator", ("test_design",),
              ValidatedTestCollection),
    StageSpec("policy_gate", 5, "planning", None, ("payload_validation",), PolicyGateResult),
    StageSpec("approval_request", 5, "planning", None, ("policy_gate",), ApprovalRequest),
    # ---- human approval happens here (outside any Flow, outside any LLM) ----
    StageSpec("execution_authorization", 5, "execution", None, ("approval_request",), None),
    StageSpec("test_execution", 6, "execution", "executor", ("execution_authorization",),
              TestExecutionResults),
    StageSpec("result_analysis", 7, "execution", "result_analyzer", ("test_execution",),
              SecurityFindings, "endpoint"),
    StageSpec("report_generation", 8, "execution", "report_generator", ("result_analysis",),
              SecurityAssessmentReport),
)  # fmt: skip

STAGE_BY_NAME = {s.name: s for s in STAGES}


@dataclass
class UnitResult(Generic[U]):
    unit: str
    value: U | None
    error: AISecError | None
    attempts: int
    run_ids: list[str]


def run_unit(
    stage: str,
    unit: str,
    fn: Callable[[], T],
    *,
    max_attempts: int,
    run_ids: list[str] | None = None,
) -> UnitResult[T]:
    """Run one unit of agent work with the retry limit; never raises AISecError."""
    last: AISecError | None = None
    for attempt in range(1, max_attempts + 1):
        with structlog.contextvars.bound_contextvars(stage=stage, unit=unit):
            try:
                value = fn()
                return UnitResult(unit, value, None, attempt, run_ids or [])
            except AISecError as exc:
                last = exc
                retry = isinstance(exc, RETRYABLE) and attempt < max_attempts
                log.warning(
                    "workflow.unit_failed",
                    stage=stage,
                    unit=unit,
                    attempt=attempt,
                    max_attempts=max_attempts,
                    error_code=exc.code,
                    will_retry=retry,
                )
                if not retry:
                    break
                time.sleep(0)  # yield; real backoff is unnecessary for a local model
    return UnitResult(unit, None, last, attempt, run_ids or [])


class BatchRunner:
    """Strategy for executing independent units (batches, endpoints)."""

    def map(self, fn: Callable[[T], UnitResult[U]], items: Sequence[T]) -> list[UnitResult[U]]:
        raise NotImplementedError


class SequentialBatchRunner(BatchRunner):
    """Default: one unit after another (a single local model serves one request at a time)."""

    def map(self, fn: Callable[[T], UnitResult[U]], items: Sequence[T]) -> list[UnitResult[U]]:
        return [fn(item) for item in items]


class ThreadPoolBatchRunner(BatchRunner):
    """Concurrent units for backends that serve requests in parallel.

    Safe because each unit is an independent single-agent crew: the execution
    logger filters CrewAI events per crew/task, and results keep input order.
    """

    def __init__(self, max_workers: int = 4) -> None:
        self.max_workers = max_workers

    def map(self, fn: Callable[[T], UnitResult[U]], items: Sequence[T]) -> list[UnitResult[U]]:
        if len(items) <= 1:
            return [fn(item) for item in items]
        with ThreadPoolExecutor(max_workers=self.max_workers) as pool:
            return list(pool.map(_with_context(fn), items))


def _with_context(fn: Callable[[T], U]) -> Callable[[T], U]:
    """Carry structlog contextvars (scan_id, stage) into worker threads."""
    import contextvars

    ctx = contextvars.copy_context()

    def call(item: T) -> U:
        return ctx.copy().run(fn, item)

    return call


def chunks(items: Sequence[T], size: int) -> list[list[T]]:
    return [list(items[i : i + size]) for i in range(0, len(items), size)]


def describe_stages() -> list[dict[str, Any]]:
    return [
        {
            "step": s.step,
            "stage": s.name,
            "flow": s.flow,
            "agent": s.agent or "deterministic code",
            "depends_on": list(s.depends_on),
            "output": s.output.__name__ if s.output else None,
            "parallel_unit": s.parallel_unit,
        }
        for s in STAGES
    ]
