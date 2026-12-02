"""Execution logging: CrewAI event bus -> structured log lines + run metrics.

Design notes (verified against crewai 1.15.41):

* Handlers are registered with ``crewai_event_bus.on`` and removed with ``off``
  rather than ``scoped_handlers()``, because the latter temporarily detaches
  *every* handler (including CrewAI's own listeners).
* Sync handlers run on the bus's thread pool, so metrics are guarded by a lock,
  ``run_id`` is bound explicitly (contextvars do not cross threads), and
  ``flush()`` is called before detaching so no event is lost.
* Events are filtered to this run's crew/tasks, so concurrent crews in one
  process do not pollute each other's logs.
* Prompts and responses are never logged at INFO (they may contain target data);
  sizes, token usage and timings are. DEBUG adds short previews.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from types import TracebackType
from typing import Any

from crewai import Crew
from crewai.events import (
    AgentExecutionCompletedEvent,
    AgentExecutionErrorEvent,
    AgentExecutionStartedEvent,
    CrewKickoffCompletedEvent,
    CrewKickoffFailedEvent,
    CrewKickoffStartedEvent,
    LLMCallCompletedEvent,
    LLMCallFailedEvent,
    LLMCallStartedEvent,
    LLMGuardrailCompletedEvent,
    TaskCompletedEvent,
    TaskFailedEvent,
    TaskStartedEvent,
    crewai_event_bus,
)
from crewai.events.base_events import BaseEvent

from aisec_worker.logging_setup import get_logger

_PREVIEW_CHARS = 300


@dataclass
class RunMetrics:
    llm_calls: int = 0
    llm_failures: int = 0
    llm_seconds: float = 0.0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    guardrail_failures: int = 0
    tasks_completed: int = 0
    tasks_failed: int = 0
    task_seconds: dict[str, float] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "llm_calls": self.llm_calls,
            "llm_failures": self.llm_failures,
            "llm_seconds": round(self.llm_seconds, 1),
            "prompt_tokens": self.prompt_tokens,
            "completion_tokens": self.completion_tokens,
            "guardrail_failures": self.guardrail_failures,
            "tasks_completed": self.tasks_completed,
            "tasks_failed": self.tasks_failed,
            "task_seconds": {k: round(v, 1) for k, v in self.task_seconds.items()},
        }


def _preview(value: Any) -> str:
    text = value if isinstance(value, str) else repr(value)
    return text[:_PREVIEW_CHARS] + ("…" if len(text) > _PREVIEW_CHARS else "")


def _message_chars(messages: Any) -> int:
    if isinstance(messages, str):
        return len(messages)
    if isinstance(messages, list):
        return sum(len(str(m.get("content", ""))) for m in messages if isinstance(m, dict))
    return 0


class ExecutionLogger:
    """Context manager that logs one crew run. Use around ``crew.kickoff()``."""

    def __init__(
        self,
        crew: Crew,
        *,
        run_id: str,
        crew_name: str,
        flush_timeout_s: float = 10.0,
        context: dict[str, Any] | None = None,
    ):
        self.crew = crew
        self.run_id = run_id
        self.crew_name = crew_name
        self.metrics = RunMetrics()
        self._flush_timeout_s = flush_timeout_s
        self._task_ids = {str(t.id) for t in crew.tasks}
        self._lock = threading.Lock()
        self._starts: dict[str, float] = {}
        self._handlers: list[tuple[type[BaseEvent], Any]] = []
        # Bound explicitly: handlers run on the bus thread pool, where contextvars are absent.
        self.log = get_logger("aisec.crew", run_id=run_id, crew=crew_name, **(context or {}))

    # -- lifecycle ---------------------------------------------------------------------------

    def __enter__(self) -> ExecutionLogger:
        handlers: dict[type[BaseEvent], Any] = {
            CrewKickoffStartedEvent: self._on_crew_started,
            CrewKickoffCompletedEvent: self._on_crew_completed,
            CrewKickoffFailedEvent: self._on_crew_failed,
            TaskStartedEvent: self._on_task_started,
            TaskCompletedEvent: self._on_task_completed,
            TaskFailedEvent: self._on_task_failed,
            AgentExecutionStartedEvent: self._on_agent_started,
            AgentExecutionCompletedEvent: self._on_agent_completed,
            AgentExecutionErrorEvent: self._on_agent_error,
            LLMCallStartedEvent: self._on_llm_started,
            LLMCallCompletedEvent: self._on_llm_completed,
            LLMCallFailedEvent: self._on_llm_failed,
            LLMGuardrailCompletedEvent: self._on_guardrail_completed,
        }
        for event_type, handler in handlers.items():
            crewai_event_bus.on(event_type)(handler)
            self._handlers.append((event_type, handler))
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        if not crewai_event_bus.flush(timeout=self._flush_timeout_s):
            self.log.warning("crew.event_flush_timeout", timeout_s=self._flush_timeout_s)
        for event_type, handler in self._handlers:
            crewai_event_bus.off(event_type, handler)
        self._handlers.clear()

    # -- filtering ---------------------------------------------------------------------------

    def _mine(self, source: Any, event: BaseEvent) -> bool:
        if isinstance(
            event, CrewKickoffStartedEvent | CrewKickoffCompletedEvent | CrewKickoffFailedEvent
        ):
            return source is self.crew or getattr(event, "crew", None) is self.crew
        task_id = event.task_id
        if task_id is None:
            task = getattr(event, "task", None) or getattr(event, "from_task", None)
            task_id = str(task.id) if task is not None and hasattr(task, "id") else None
        return task_id is None or task_id in self._task_ids

    def _elapsed(self, key: str) -> float | None:
        start = self._starts.pop(key, None)
        return None if start is None else time.perf_counter() - start

    # -- crew --------------------------------------------------------------------------------

    def _on_crew_started(self, source: Any, event: CrewKickoffStartedEvent) -> None:
        if not self._mine(source, event):
            return
        with self._lock:
            self._starts["crew"] = time.perf_counter()
        self.log.info("crew.started", inputs=sorted((event.inputs or {}).keys()))

    def _on_crew_completed(self, source: Any, event: CrewKickoffCompletedEvent) -> None:
        if not self._mine(source, event):
            return
        with self._lock:
            elapsed = self._elapsed("crew")
        self.log.info(
            "crew.completed",
            duration_s=round(elapsed, 1) if elapsed else None,
            total_tokens=event.total_tokens,
        )

    def _on_crew_failed(self, source: Any, event: CrewKickoffFailedEvent) -> None:
        if not self._mine(source, event):
            return
        with self._lock:
            elapsed = self._elapsed("crew")
        self.log.error(
            "crew.failed", duration_s=round(elapsed, 1) if elapsed else None, error=event.error
        )

    # -- tasks -------------------------------------------------------------------------------

    def _on_task_started(self, source: Any, event: TaskStartedEvent) -> None:
        if not self._mine(source, event):
            return
        with self._lock:
            self._starts[f"task:{event.task_id}"] = time.perf_counter()
        self.log.info("task.started", task=event.task_name, agent=event.agent_role)

    def _on_task_completed(self, source: Any, event: TaskCompletedEvent) -> None:
        if not self._mine(source, event):
            return
        output = event.output
        with self._lock:
            elapsed = self._elapsed(f"task:{event.task_id}")
            self.metrics.tasks_completed += 1
            if elapsed is not None and event.task_name:
                self.metrics.task_seconds[event.task_name] = elapsed
        self.log.info(
            "task.completed",
            task=event.task_name,
            agent=event.agent_role,
            duration_s=round(elapsed, 1) if elapsed else None,
            structured=output.pydantic is not None,
            output_model=type(output.pydantic).__name__ if output.pydantic is not None else None,
            raw_chars=len(output.raw or ""),
        )

    def _on_task_failed(self, source: Any, event: TaskFailedEvent) -> None:
        if not self._mine(source, event):
            return
        with self._lock:
            elapsed = self._elapsed(f"task:{event.task_id}")
            self.metrics.tasks_failed += 1
        self.log.error(
            "task.failed",
            task=event.task_name,
            agent=event.agent_role,
            duration_s=round(elapsed, 1) if elapsed else None,
            error=event.error,
        )

    # -- agents ------------------------------------------------------------------------------

    def _on_agent_started(self, source: Any, event: AgentExecutionStartedEvent) -> None:
        if not self._mine(source, event):
            return
        self.log.debug(
            "agent.started",
            agent=event.agent.role,
            tools=[t.name for t in (event.tools or [])],
            prompt_chars=len(event.task_prompt or ""),
        )

    def _on_agent_completed(self, source: Any, event: AgentExecutionCompletedEvent) -> None:
        if not self._mine(source, event):
            return
        self.log.debug(
            "agent.completed", agent=event.agent.role, output_chars=len(event.output or "")
        )

    def _on_agent_error(self, source: Any, event: AgentExecutionErrorEvent) -> None:
        if not self._mine(source, event):
            return
        self.log.error("agent.error", agent=event.agent.role, error=event.error)

    # -- llm ---------------------------------------------------------------------------------

    def _on_llm_started(self, source: Any, event: LLMCallStartedEvent) -> None:
        if not self._mine(source, event):
            return
        with self._lock:
            self._starts[f"llm:{event.call_id}"] = time.perf_counter()
        self.log.debug(
            "llm.call_started",
            model=event.model,
            agent=event.agent_role,
            task=event.task_name,
            prompt_chars=_message_chars(event.messages),
            tools=len(event.tools or []),
        )

    def _on_llm_completed(self, source: Any, event: LLMCallCompletedEvent) -> None:
        if not self._mine(source, event):
            return
        usage = event.usage or {}
        prompt_tokens = int(usage.get("prompt_tokens") or 0)
        completion_tokens = int(usage.get("completion_tokens") or 0)
        with self._lock:
            elapsed = self._elapsed(f"llm:{event.call_id}")
            self.metrics.llm_calls += 1
            self.metrics.prompt_tokens += prompt_tokens
            self.metrics.completion_tokens += completion_tokens
            if elapsed is not None:
                self.metrics.llm_seconds += elapsed
        duration = round(elapsed, 1) if elapsed else None
        tps = round(completion_tokens / elapsed, 1) if elapsed and completion_tokens else None
        self.log.info(
            "llm.call_completed",
            model=event.model,
            agent=event.agent_role,
            task=event.task_name,
            duration_s=duration,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            tokens_per_s=tps,
            finish_reason=event.finish_reason,
        )
        self.log.debug(
            "llm.response_preview", task=event.task_name, preview=_preview(event.response)
        )

    def _on_llm_failed(self, source: Any, event: LLMCallFailedEvent) -> None:
        if not self._mine(source, event):
            return
        with self._lock:
            elapsed = self._elapsed(f"llm:{event.call_id}")
            self.metrics.llm_failures += 1
        self.log.error(
            "llm.call_failed",
            model=event.model,
            agent=event.agent_role,
            task=event.task_name,
            duration_s=round(elapsed, 1) if elapsed else None,
            error=_preview(event.error),
        )

    # -- guardrails --------------------------------------------------------------------------

    def _on_guardrail_completed(self, source: Any, event: LLMGuardrailCompletedEvent) -> None:
        if not self._mine(source, event):
            return
        if event.success:
            self.log.info("guardrail.passed", task=event.task_name, retry=event.retry_count)
            return
        with self._lock:
            self.metrics.guardrail_failures += 1
        self.log.warning(
            "guardrail.rejected",
            task=event.task_name,
            retry=event.retry_count,
            error=_preview(event.error),
        )
