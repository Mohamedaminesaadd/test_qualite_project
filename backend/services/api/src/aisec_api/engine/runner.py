"""RecordingAgentRunner: every agent run of a scan becomes an AgentExecution row.

Wraps the worker's ``AgentRunner``. Before each agent runs, it checks whether the scan
was cancelled (``ScanCancelled`` stops the whole workflow: it is deliberately not an
``AISecError``, so no retry, tolerance or fallback absorbs it). It records the stage and
unit, a hash and size of the input, the validated output (redacted), the models, timing
and crew metrics, or the error.
"""

from __future__ import annotations

import hashlib
import time
from collections.abc import Callable, Mapping, Sequence
from contextlib import AbstractContextManager
from datetime import UTC, datetime
from typing import Any

import structlog
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from aisec_api.db.models import AgentExecution, AgentRunStatus, ScanJob, SecurityScan
from aisec_api.redaction import redact_json, redact_text
from aisec_worker.agents.base import AgentDefinition, AgentRun, AgentRunner
from aisec_worker.config import Settings
from aisec_worker.errors import classify_exception
from aisec_worker.llm.factory import LLMFactory

SessionFactory = Callable[[], AbstractContextManager[Session]]


class ScanCancelled(Exception):
    """Raised between agent runs when the scan was cancelled."""


class RecordingAgentRunner(AgentRunner):
    def __init__(
        self,
        settings: Settings,
        llm_factory: LLMFactory | None = None,
        *,
        sessions: SessionFactory,
        scan_pk: int,
        job_pk: int | None = None,
    ) -> None:
        super().__init__(settings, llm_factory)
        self.sessions = sessions
        self.scan_pk = scan_pk
        self.job_pk = job_pk

    def cancelled(self) -> bool:
        with self.sessions() as session:
            return bool(
                session.scalar(
                    select(SecurityScan.cancel_requested).where(SecurityScan.id == self.scan_pk)
                )
            )

    def run(
        self,
        definition: AgentDefinition,  # type: ignore[type-arg]
        data: Any,
        *,
        tools: Sequence[Any] = (),
        extras: Mapping[str, Any] | None = None,
        preflight: bool = True,
    ) -> AgentRun:  # type: ignore[type-arg]
        if self.cancelled():
            raise ScanCancelled(f"scan cancelled before the {definition.title} ran")
        value = self.validate_input(definition, data)
        payload = value.model_dump_json().encode()
        ctx = structlog.contextvars.get_contextvars()
        row_id = self._start(definition, payload, ctx)
        started = time.monotonic()
        try:
            result = super().run(definition, value, tools=tools, extras=extras, preflight=preflight)
        except Exception as exc:
            error = classify_exception(exc)
            self._finish(
                row_id,
                status=AgentRunStatus.FAILED,
                duration=time.monotonic() - started,
                error_code=error.code,
                error_message=redact_text(error.message, 2000),
                **_failed_run_fields(exc),
            )
            raise
        self._finish(
            row_id,
            status=AgentRunStatus.SUCCEEDED,
            duration=time.monotonic() - started,
            output=redact_json(result.output.model_dump(mode="json")),
            run_id=result.run.run_id,
            models=list(result.run.models),
            metrics=redact_json(dict(result.run.metrics)),
        )
        return result

    # -- persistence ---------------------------------------------------------------------------

    def _start(self, definition: AgentDefinition, payload: bytes, ctx: Mapping[str, Any]) -> int:  # type: ignore[type-arg]
        with self.sessions() as session:
            row = AgentExecution(
                scan_pk=self.scan_pk,
                stage=str(ctx.get("stage") or "")[:40] or None,
                unit=str(ctx.get("unit") or "")[:40] or None,
                agent_key=definition.key,
                agent_title=definition.title[:100],
                status=AgentRunStatus.RUNNING,
                started_at=datetime.now(UTC),
                models=[],
                metrics={},
                input_sha256=hashlib.sha256(payload).hexdigest(),
                input_bytes=len(payload),
            )
            session.add(row)
            self._heartbeat(session)
            session.commit()
            return row.id

    def _finish(
        self, row_id: int, *, status: AgentRunStatus, duration: float, **fields: Any
    ) -> None:
        with self.sessions() as session:
            session.execute(
                update(AgentExecution)
                .where(AgentExecution.id == row_id)
                .values(
                    status=status,
                    finished_at=datetime.now(UTC),
                    duration_s=round(duration, 3),
                    **fields,
                )
            )
            self._heartbeat(session)
            session.commit()

    def _heartbeat(self, session: Session) -> None:
        if self.job_pk is not None:
            session.execute(
                update(ScanJob)
                .where(ScanJob.id == self.job_pk)
                .values(heartbeat_at=datetime.now(UTC))
            )


def _failed_run_fields(exc: BaseException) -> dict[str, Any]:
    """Metrics of a failed crew run (LLM calls, tokens, time), if the error carries them."""
    seen: BaseException | None = exc
    for _ in range(5):  # the error raised by run_crew may be wrapped
        if seen is None:
            break
        metrics = getattr(seen, "run_metrics", None)
        if metrics:
            return {
                "run_id": getattr(seen, "run_id", None),
                "models": list(getattr(seen, "run_models", []) or []),
                "metrics": redact_json(dict(metrics)),
            }
        seen = seen.__cause__ or seen.__context__
    return {}
