"""Agent 5: Security Test Executor Agent (Authorized Test Operator).

Input   ``ExecutionRequest``: scan id, approved test counts per priority, budget.
Output  ``ExecutionSummary``: batches, counts, completed priorities, stop reason.
Tools   exactly four ``ScanBoundTool``s bound to an ``ExecutionService`` and one
        scan: execute_next_batch, get_execution_status, retry_failed,
        pause_execution. Enum arguments only.

The agent is the *only* one with tools, and its tools reach only the separate,
deterministic execution service. That service decides which tests run and how,
and refuses anything not authorized. ``run_executor``:

* checks authorization with the service before any LLM call;
* re-raises a fatal tool error (not authorized / service unavailable) after
  kickoff, whatever the agent answered;
* verifies the agent's reported numbers against the service's authoritative
  status (guardrail) and returns that status alongside the summary.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from aisec_worker.agents.base import AgentDefinition, AgentRunner, PromptParts
from aisec_worker.agents.tools.execution import ExecutionToolContext, build_execution_tools
from aisec_worker.contracts.execution import ExecutionRequest, ExecutionStatus, ExecutionSummary
from aisec_worker.errors import AISecError, ExecutionNotAuthorizedError
from aisec_worker.execution.service import ExecutionService


def render(data: ExecutionRequest) -> PromptParts:
    # Everything here is produced by code (validated scan id, counts): trusted.
    return (
        {
            "scan_id": data.scan_id,
            "plan_json": json.dumps(data.approved_tests, sort_keys=True),
            "budget": str(data.budget),
            # Defaults; run_executor substitutes this run's configured limits.
            "batch_size": "10",
            "max_tool_calls": "12",
        },
        {},
    )


def check(data: ExecutionRequest, out: ExecutionSummary, extras: Mapping[str, Any]) -> list[str]:
    ctx: ExecutionToolContext | None = extras.get("ctx")
    if ctx is None:
        return ["internal error: execution context missing"]
    if ctx.fatal_error is not None:
        return []  # run_executor raises the fatal error; don't loop the agent
    status = ctx.service.status(data.scan_id)
    errors: list[str] = []
    if out.tests_executed != status.executed or out.tests_failed != status.failed:
        errors.append(
            f"Report the service's numbers exactly: tests_executed={status.executed}, "
            f"tests_failed={status.failed} (call get_execution_status if unsure)."
        )
    if out.stop_reason == "completed" and status.total_remaining > 0 and status.state != "paused":
        errors.append(
            f"stop_reason 'completed' is wrong: {status.total_remaining} approved tests remain; "
            "continue executing or report why you stopped."
        )
    return errors


EXECUTOR: AgentDefinition[ExecutionRequest, ExecutionSummary] = AgentDefinition(
    key="executor",
    title="Security Test Executor Agent",
    input_model=ExecutionRequest,
    output_model=ExecutionSummary,
    temperature=0.0,
    render=render,
    check=check,
    error_handling=(
        "Scan not authorized (checked before any LLM call, and by the service on every "
        "call) -> ExecutionNotAuthorizedError; nothing is sent to the target.",
        "Execution service unreachable -> ExecutionServiceUnavailableError (fatal, re-raised "
        "after kickoff).",
        "Recoverable service errors are returned to the agent as tool output.",
        "Tool-call budget exhausted -> tools refuse; agent must stop (stop_reason "
        "'tool_call_limit').",
        "Reported numbers differ from the service's status -> guardrail feedback and retry "
        "-> GuardrailRejectedError.",
        "Fallback: aisec_worker.execution.run_deterministic_execution (same service, no LLM).",
    ),
)


@dataclass(frozen=True)
class ExecutorOutcome:
    summary: ExecutionSummary
    status: ExecutionStatus
    tool_calls: list[dict[str, Any]] = field(default_factory=list)
    used_agent: bool = True


def run_executor(
    runner: AgentRunner,
    service: ExecutionService,
    request: ExecutionRequest | Mapping[str, Any],
    *,
    preflight: bool = True,
) -> ExecutorOutcome:
    request = runner.validate_input(EXECUTOR, request)
    status = service.status(request.scan_id)
    if not status.authorized:
        raise ExecutionNotAuthorizedError(
            f"scan {request.scan_id!r} is not authorized for execution"
        )
    if status.total_remaining == 0:
        summary = ExecutionSummary(
            batches_requested=0,
            tests_executed=status.executed,
            tests_failed=status.failed,
            priorities_completed=[],
            stop_reason="nothing_to_execute",
            notes=["No approved tests were pending; the agent was not started."],
        )
        return ExecutorOutcome(summary=summary, status=status, used_agent=False)

    settings = runner.settings
    profile = EXECUTOR.profile
    ctx = ExecutionToolContext(
        service=service,
        scan_id=request.scan_id,
        batch_size=settings.execution_batch_size,
        max_calls=min(settings.execution_max_tool_calls, profile.max_tool_calls),
    )
    definition = _with_limits(ctx)
    try:
        result = runner.run(
            definition,
            request,
            tools=build_execution_tools(ctx),
            extras={"ctx": ctx},
            preflight=preflight,
        )
    except AISecError as exc:
        if ctx.fatal_error is not None:
            raise ctx.fatal_error from exc
        raise
    if ctx.fatal_error is not None:
        raise ctx.fatal_error
    return ExecutorOutcome(
        summary=result.output, status=service.status(request.scan_id), tool_calls=list(ctx.audit)
    )


def _with_limits(ctx: ExecutionToolContext) -> AgentDefinition[ExecutionRequest, ExecutionSummary]:
    """Same definition, with this run's batch size and call budget in the prompt."""

    def render_with_limits(data: ExecutionRequest) -> PromptParts:
        trusted, untrusted = render(data)
        trusted.update({"batch_size": str(ctx.batch_size), "max_tool_calls": str(ctx.max_calls)})
        return trusted, untrusted

    return AgentDefinition(
        key=EXECUTOR.key,
        title=EXECUTOR.title,
        input_model=EXECUTOR.input_model,
        output_model=EXECUTOR.output_model,
        temperature=EXECUTOR.temperature,
        render=render_with_limits,
        check=EXECUTOR.check,
        error_handling=EXECUTOR.error_handling,
    )
