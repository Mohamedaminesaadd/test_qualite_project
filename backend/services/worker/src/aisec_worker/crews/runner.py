"""Generic, instrumented crew execution.

Every crew in the platform runs through ``run_crew`` so that all runs get the
same guarantees:

1. **Preflight** - provider health check for every model the crew uses; fail
   fast with a typed error instead of a stack trace deep inside CrewAI.
2. **Execution logging** - CrewAI events -> structured logs + metrics.
3. **Error mapping** - any failure becomes an ``AISecError`` subclass.
4. **Output validation** - every task must have produced its declared
   Pydantic model; nothing unvalidated leaves this function.
"""

from __future__ import annotations

import time
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

import structlog
from crewai import Agent, Crew
from pydantic import BaseModel

from aisec_worker.agents.permissions import AgentSecurityProfile, verify_crew
from aisec_worker.errors import (
    AISecError,
    LLMConnectionError,
    ModelMisconfiguredError,
    ModelNotAvailableError,
    StructuredOutputError,
    classify_exception,
)
from aisec_worker.llm.base import HealthReport, HealthStatus
from aisec_worker.llm.factory import LLMFactory
from aisec_worker.logging_setup import get_logger
from aisec_worker.observability.crew_events import ExecutionLogger

log = get_logger("aisec.runner")


@dataclass(frozen=True)
class CrewRunResult:
    run_id: str
    crew_name: str
    outputs: dict[str, BaseModel]
    duration_s: float
    models: list[str]
    metrics: dict[str, Any] = field(default_factory=dict)
    health: list[HealthReport] = field(default_factory=list)

    def summary(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "crew": self.crew_name,
            "models": self.models,
            "duration_s": round(self.duration_s, 1),
            **self.metrics,
        }


def _raise_for_health(reports: list[HealthReport]) -> None:
    for report in reports:
        if report.status is HealthStatus.UNHEALTHY:
            failed = {c.name: c.detail for c in report.failed()}
            message = f"LLM preflight failed for model {report.model!r}: " + "; ".join(
                f"{name}: {detail}" for name, detail in failed.items()
            )
            if "reachable" in failed:
                raise LLMConnectionError(message)
            if "model_available" in failed:
                raise ModelNotAvailableError(message)
            raise ModelMisconfiguredError(message)
        for check in report.failed():
            log.warning(
                "preflight.degraded", model=report.model, check=check.name, detail=check.detail
            )


def run_crew(
    crew: Crew,
    *,
    inputs: Mapping[str, Any],
    expected_outputs: Mapping[str, type[BaseModel]],
    llm_factory: LLMFactory,
    agent_keys: list[str],
    preflight: bool = True,
    run_id: str | None = None,
    permissions: Sequence[tuple[Agent, AgentSecurityProfile]] | None = None,
) -> CrewRunResult:
    run_id = run_id or uuid.uuid4().hex[:12]
    crew_name = crew.name or "crew"
    models = llm_factory.models_in_use(agent_keys)
    bound = structlog.contextvars.bound_contextvars(run_id=run_id, crew=crew_name)

    with bound:
        log.info("run.started", models=models, tasks=list(expected_outputs))
        # Security first: nothing runs (not even preflight) unless every agent matches its
        # frozen profile. Unassigned agents are held to "no tools at all".
        verify_crew(crew, permissions)
        reports: list[HealthReport] = []
        if preflight:
            reports = llm_factory.health_check(agent_keys)
            _raise_for_health(reports)

        start = time.perf_counter()
        context = {
            k: v
            for k, v in structlog.contextvars.get_contextvars().items()
            if k in ("scan_id", "stage", "unit")
        }
        execution = ExecutionLogger(crew, run_id=run_id, crew_name=crew_name, context=context)
        try:
            with execution:
                crew.kickoff(inputs=dict(inputs))
        except Exception as exc:
            error = classify_exception(exc)
            log.error(
                "run.failed",
                error_code=error.code,
                error=error.message,
                hint=error.hint,
                duration_s=round(time.perf_counter() - start, 1),
                **execution.metrics.as_dict(),
            )
            error.run_id, error.run_models = run_id, list(models)
            error.run_metrics = execution.metrics.as_dict()
            raise error from exc
        duration = time.perf_counter() - start

        outputs = _collect_outputs(crew, expected_outputs)
        result = CrewRunResult(
            run_id=run_id,
            crew_name=crew_name,
            outputs=outputs,
            duration_s=duration,
            models=models,
            metrics=execution.metrics.as_dict(),
            health=reports,
        )
        log.info("run.completed", **result.summary())
        return result


def _collect_outputs(
    crew: Crew, expected_outputs: Mapping[str, type[BaseModel]]
) -> dict[str, BaseModel]:
    by_name = {t.name: t for t in crew.tasks}
    outputs: dict[str, BaseModel] = {}
    for task_name, model in expected_outputs.items():
        task = by_name.get(task_name)
        if task is None:
            raise StructuredOutputError(f"Crew has no task named {task_name!r}")
        value = task.output.pydantic if task.output is not None else None
        if not isinstance(value, model):
            raw = (task.output.raw if task.output is not None else "")[:300]
            raise StructuredOutputError(
                f"Task {task_name!r} did not produce a valid {model.__name__} (raw: {raw!r})"
            )
        # Re-validate from JSON: proves the output is real, schema-valid JSON, not just an object.
        try:
            outputs[task_name] = model.model_validate_json(value.model_dump_json())
        except Exception as exc:  # pragma: no cover - defensive
            raise StructuredOutputError(f"Task {task_name!r} output failed re-validation") from exc
    return outputs


__all__ = ["AISecError", "CrewRunResult", "run_crew"]
