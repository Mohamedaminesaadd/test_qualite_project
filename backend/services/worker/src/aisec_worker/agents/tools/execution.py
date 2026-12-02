"""The Executor agent's tools: the only way any agent can cause traffic to a target.

* Bound at construction to one ``ExecutionService`` and one scan id. The LLM
  supplies only an enum (priority, error class, pause reason).
* They return counts, health and budget; never response bodies, so target
  content cannot reach the Executor's context.
* A hard call budget per run (``max_calls``) bounds what a looping model can do.
* "Not authorized" or "service unavailable" is fatal. The tool records the
  error and tells the agent to stop, and the caller re-raises it after
  kickoff, whatever the agent answers.
"""

from __future__ import annotations

import json
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, PrivateAttr

from aisec_worker.agents.tools.base import ScanBoundTool
from aisec_worker.errors import (
    ExecutionNotAuthorizedError,
    ExecutionServiceError,
    ExecutionServiceUnavailableError,
)
from aisec_worker.execution.service import ExecutionService
from aisec_worker.logging_setup import get_logger

log = get_logger("aisec.executor.tools")

OWNER = "executor"


@dataclass
class ExecutionToolContext:
    service: ExecutionService
    scan_id: str
    batch_size: int
    max_calls: int
    calls: int = 0
    fatal_error: ExecutionServiceError | None = None
    audit: list[dict[str, Any]] = field(default_factory=list)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def invoke(self, tool: str, args: dict[str, Any], action: Callable[[], BaseModel]) -> str:
        with self._lock:
            if self.fatal_error is not None:
                return self._stop_message()
            if self.calls >= self.max_calls:
                self.audit.append({"tool": tool, "args": args, "outcome": "call_limit"})
                return (
                    "LIMIT REACHED: no more tool calls are allowed in this run. Give your final "
                    "answer now with stop_reason 'tool_call_limit'."
                )
            self.calls += 1
            try:
                result = action()
            except (ExecutionNotAuthorizedError, ExecutionServiceUnavailableError) as exc:
                self.fatal_error = exc
                self.audit.append({"tool": tool, "args": args, "outcome": exc.code})
                log.error(
                    "executor.tool_fatal", tool=tool, error_code=exc.code, scan_id=self.scan_id
                )
                return self._stop_message()
            except ExecutionServiceError as exc:
                self.audit.append({"tool": tool, "args": args, "outcome": exc.code})
                return f"ERROR from execution service ({exc.code}): {exc.message}"
            payload = result.model_dump(mode="json")
            self.audit.append({"tool": tool, "args": args, "outcome": "ok"})
            log.info("executor.tool_call", tool=tool, scan_id=self.scan_id, **args)
            return json.dumps(payload, separators=(",", ":"))

    def _stop_message(self) -> str:
        code = self.fatal_error.code if self.fatal_error else "error"
        return (
            f"STOP ({code}): execution is not possible for this scan. Do not call any more "
            "tools. Give your final answer now with stop_reason 'operator_policy'."
        )


class _Args(BaseModel):
    model_config = ConfigDict(extra="forbid")


class PriorityArgs(_Args):
    priority: Literal["P1", "P2", "P3"]


class RetryArgs(_Args):
    error_class: Literal["timeout", "rate_limited", "connection"]


class PauseArgs(_Args):
    reason: Literal["target_unhealthy", "budget_exhausted", "error_rate_high", "operator_policy"]


class NoArgs(_Args):
    pass


class _ExecutionTool(ScanBoundTool):
    owner_key: str = OWNER
    _ctx: ExecutionToolContext = PrivateAttr()

    def bind(self, ctx: ExecutionToolContext) -> _ExecutionTool:
        self._ctx = ctx
        return self


class ExecuteNextBatchTool(_ExecutionTool):
    name: str = "execute_next_batch"
    description: str = (
        "Ask the deterministic execution service to run the next batch of APPROVED tests of "
        "one priority (P1 first). Returns counts, remaining tests, target health and budget."
    )
    args_schema: type[BaseModel] = PriorityArgs

    def _run(self, priority: str) -> str:
        ctx = self._ctx
        return ctx.invoke(
            self.name,
            {"priority": priority},
            lambda: ctx.service.execute_next_batch(ctx.scan_id, priority, ctx.batch_size),  # type: ignore[arg-type]
        )


class GetExecutionStatusTool(_ExecutionTool):
    name: str = "get_execution_status"
    description: str = (
        "Get the authoritative execution status: tests executed and failed, remaining tests per "
        "priority, budget, target health and whether execution is authorized."
    )
    args_schema: type[BaseModel] = NoArgs

    def _run(self) -> str:
        ctx = self._ctx
        return ctx.invoke(self.name, {}, lambda: ctx.service.status(ctx.scan_id))


class RetryFailedTool(_ExecutionTool):
    name: str = "retry_failed"
    description: str = "Retry tests that failed with one transient error class, once."
    args_schema: type[BaseModel] = RetryArgs

    def _run(self, error_class: str) -> str:
        ctx = self._ctx
        return ctx.invoke(
            self.name,
            {"error_class": error_class},
            lambda: ctx.service.retry_failed(ctx.scan_id, error_class),  # type: ignore[arg-type]
        )


class PauseExecutionTool(_ExecutionTool):
    name: str = "pause_execution"
    description: str = "Stop execution for this scan (e.g. the target is unhealthy)."
    args_schema: type[BaseModel] = PauseArgs

    def _run(self, reason: str) -> str:
        ctx = self._ctx
        return ctx.invoke(
            self.name,
            {"reason": reason},
            lambda: ctx.service.pause(ctx.scan_id, reason),  # type: ignore[arg-type]
        )


def build_execution_tools(ctx: ExecutionToolContext) -> list[ScanBoundTool]:
    return [
        ExecuteNextBatchTool().bind(ctx),
        GetExecutionStatusTool().bind(ctx),
        RetryFailedTool().bind(ctx),
        PauseExecutionTool().bind(ctx),
    ]
