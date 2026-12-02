"""Shared machinery of the campaign flows: dependencies and the stage wrapper."""

from __future__ import annotations

import time
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, TypeVar

import structlog

from aisec_worker.agents.base import AgentRunner
from aisec_worker.agents.tools.context import ToolContext
from aisec_worker.catalogue import SafeTestingCatalogue
from aisec_worker.contracts.common import Priority
from aisec_worker.contracts.scope import LabScope
from aisec_worker.errors import AISecError
from aisec_worker.execution.service import ExecutionService
from aisec_worker.logging_setup import get_logger
from aisec_worker.policy.authorization import AuthorizationSource
from aisec_worker.policy.security_policy import SecurityPolicy
from aisec_worker.workflow.contracts import ScanPhase, ScanState, StageRecord
from aisec_worker.workflow.evidence import EvidenceProvider
from aisec_worker.workflow.guards import WorkflowError, require
from aisec_worker.workflow.stages import (
    STAGE_BY_NAME,
    BatchRunner,
    SequentialBatchRunner,
    UnitResult,
)
from aisec_worker.workflow.store import CampaignStore
from aisec_worker.zap.source import ZapResultsSource

log = get_logger("aisec.workflow")

T = TypeVar("T")

ExecutionServiceFactory = Callable[[str, dict[Priority, int], int], ExecutionService]


class StageFailedError(WorkflowError):
    code = "stage_failed"


@dataclass
class CampaignDeps:
    """Everything the flows need, injected by code (never chosen by an agent)."""

    runner: AgentRunner
    catalogue: SafeTestingCatalogue
    scope: LabScope
    authorizations: AuthorizationSource
    spec: bytes
    spec_name: str
    store: CampaignStore
    execution_service_factory: ExecutionServiceFactory
    evidence_provider: EvidenceProvider
    batch_runner: BatchRunner = field(default_factory=SequentialBatchRunner)
    use_tools: bool = False
    zap_source: ZapResultsSource | None = None
    simulated: bool = True
    clock: Callable[[], datetime] = field(default=lambda: datetime.now(UTC))

    @property
    def settings(self):  # type: ignore[no-untyped-def]
        return self.runner.settings

    def policy(self, inventory: Sequence[Any]) -> SecurityPolicy:
        return SecurityPolicy(
            self.scope,
            catalogue=self.catalogue,
            inventory=inventory,
            authorizations=self.authorizations,
            clock=self.clock,
        )

    def tool_context(self, **data: Any) -> ToolContext | None:
        """Read-only tools for agents, only when enabled (slower on CPU; see docs/TOOLS.md)."""
        if not self.use_tools:
            return None
        return ToolContext(
            scope=self.scope,
            authorizations=self.authorizations,
            catalogue=self.catalogue,
            specs={"spec": self.spec},
            zap_source=self.zap_source,
            clock=self.clock,
            **data,
        )


def add_note(record: StageRecord, text: str) -> None:
    record.note = f"{record.note}; {text}" if record.note else text


class CampaignStages:
    """Mixed into the Flows: run a stage with timing, logging, persistence and failure capture."""

    @property
    def deps(self) -> CampaignDeps:
        raise NotImplementedError

    @property
    def scan_state(self) -> ScanState:
        raise NotImplementedError

    @contextmanager
    def stage(self, name: str) -> Iterator[StageRecord]:
        state, deps = self.scan_state, self.deps
        spec = STAGE_BY_NAME[name]
        record = StageRecord(stage=name, status="running", started_at=deps.clock())
        state.stages.append(record)
        start = time.perf_counter()
        with structlog.contextvars.bound_contextvars(scan_id=state.scan_id, stage=name):
            log.info("workflow.stage_started", step=spec.step, agent=spec.agent or "deterministic")
            try:
                yield record
            except Exception as exc:
                error = (
                    exc
                    if isinstance(exc, AISecError)
                    else WorkflowError(f"{type(exc).__name__}: {exc}")
                )
                record.status = "failed"
                record.error_code = error.code
                record.error = error.message[:500]
                record.finished_at = deps.clock()
                record.duration_s = round(time.perf_counter() - start, 2)
                state.phase = ScanPhase.FAILED
                state.error = f"{name}: {error.message[:300]}"
                deps.store.save_state(state)
                log.error(
                    "workflow.stage_failed",
                    step=spec.step,
                    error_code=error.code,
                    attempts=record.attempts,
                    duration_s=record.duration_s,
                )
                if error is exc:
                    raise
                raise error from exc
            record.status = "completed"
            record.finished_at = deps.clock()
            record.duration_s = round(time.perf_counter() - start, 2)
            deps.store.save_state(state)
            log.info(
                "workflow.stage_completed",
                step=spec.step,
                attempts=record.attempts,
                duration_s=record.duration_s,
                note=record.note,
            )

    def tolerate(
        self, record: StageRecord, results: list[UnitResult[T]], *, what: str
    ) -> list[UnitResult[T]]:
        """Accept partial failure up to MAX_FAILED_BATCH_RATIO; otherwise fail the stage."""
        record.attempts = max((r.attempts for r in results), default=0)
        failed = [r for r in results if r.error is not None]
        if not results or not failed:
            return results
        ratio = len(failed) / len(results)
        limit = self.deps.settings.max_failed_batch_ratio
        if len(failed) == len(results) or ratio > limit:
            first = failed[0].error
            require(first, "first")
            raise StageFailedError(
                f"{len(failed)}/{len(results)} {what} failed (limit {limit:.0%}); first error "
                f"[{first.code}]: {first.message[:200]}"
            ) from first
        add_note(record, f"{len(failed)}/{len(results)} {what} failed and were skipped")
        return results
