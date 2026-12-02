"""Agent 5: Security Test Executor Agent (tools reach only the execution service)."""

from __future__ import annotations

import json
from typing import Any

import pytest

from aisec_worker.agents.executor import EXECUTOR, run_executor
from aisec_worker.agents.permissions import EXECUTOR_TOOLS
from aisec_worker.agents.tools.base import ScanBoundTool
from aisec_worker.agents.tools.execution import ExecutionToolContext, build_execution_tools
from aisec_worker.contracts.execution import ExecutionRequest
from aisec_worker.errors import ExecutionNotAuthorizedError
from aisec_worker.execution import SimulatedExecutionService
from support.fake_llm import tool_call

SCAN = "scan-001"


def _service(**kw: Any) -> SimulatedExecutionService:
    return SimulatedExecutionService(
        scan_id=SCAN, approved=kw.pop("approved", {"P1": 3, "P2": 2}), **kw
    )


def _request(service: SimulatedExecutionService) -> ExecutionRequest:
    return ExecutionRequest(
        scan_id=SCAN, approved_tests=dict(service.approved), budget=service.budget
    )


def _final_from_status(service: SimulatedExecutionService, stop: str = "completed", **kw: Any):
    """Final answer computed when the model 'reads' the status (like a well-behaved agent)."""

    def answer(_llm: Any) -> str:
        s = service.status(SCAN)
        return json.dumps(
            {
                "batches_requested": kw.get("batches", 2),
                "tests_executed": kw.get("executed", s.executed),
                "tests_failed": s.failed,
                "priorities_completed": [p for p, n in s.remaining.items() if n == 0],
                "stop_reason": stop,
                "notes": ["Executed in priority order."],
            }
        )

    return answer


def test_definition_matches_specification() -> None:
    p = EXECUTOR.persona
    assert p["role"] == "Authorized Test Operator"
    assert p["goal"].startswith(
        "Request execution of approved tests through the deterministic execution service"
    )
    assert EXECUTOR.profile.allowed_tools == EXECUTOR_TOOLS
    assert EXECUTOR.profile.network == "execution_service_only"


def test_tools_take_only_enum_arguments_and_never_cache() -> None:
    ctx = ExecutionToolContext(service=_service(), scan_id=SCAN, batch_size=5, max_calls=10)
    tools = build_execution_tools(ctx)
    assert {t.name for t in tools} == EXECUTOR_TOOLS
    for tool in tools:
        assert isinstance(tool, ScanBoundTool) and tool.owner_key == "executor"
        assert tool.cache_function(None, None) is False
        for prop in tool.args_schema.model_json_schema().get("properties", {}).values():
            assert "enum" in prop, f"{tool.name} has a free-form argument"  # no URLs, ids, payloads


def test_executes_in_priority_order_and_reports_service_numbers(make_runner) -> None:
    service = _service()
    script = [
        [tool_call("get_execution_status")],
        [tool_call("execute_next_batch", priority="P1")],
        [tool_call("execute_next_batch", priority="P2")],
        _final_from_status(service),
    ]
    outcome = run_executor(make_runner(script), service, _request(service))

    assert outcome.summary.tests_executed == outcome.status.executed == 5
    assert outcome.summary.stop_reason == "completed"
    assert [c[0] for c in service.calls if c[0] != "status"] == [
        "execute_next_batch",
        "execute_next_batch",
    ]
    assert [c["args"] for c in outcome.tool_calls if c["tool"] == "execute_next_batch"] == [
        {"priority": "P1"},
        {"priority": "P2"},
    ]


def test_unauthorized_scan_is_refused_before_any_llm_call(make_runner, llm) -> None:
    service = _service(authorized=False)
    with pytest.raises(ExecutionNotAuthorizedError):
        run_executor(make_runner([]), service, _request(service))
    assert llm.calls == []


def test_authorization_revoked_mid_run_is_fatal_whatever_the_agent_says(make_runner) -> None:
    service = _service()

    def revoke_then_call(_llm: Any) -> list[Any]:
        service.authorized = False  # e.g. approver revoked the authorization
        return [tool_call("execute_next_batch", priority="P2")]

    script = [
        [tool_call("execute_next_batch", priority="P1")],
        revoke_then_call,
        json.dumps(
            {
                "batches_requested": 1,
                "tests_executed": 3,
                "tests_failed": 0,
                "priorities_completed": ["P1"],
                "stop_reason": "operator_policy",
                "notes": ["Stopped."],
            }
        ),
    ]
    with pytest.raises(ExecutionNotAuthorizedError):
        run_executor(make_runner(script), service, _request(service))
    assert service.status(SCAN).executed == 3  # nothing ran after revocation


def test_wrong_numbers_are_corrected_through_guardrail_feedback(make_runner, llm) -> None:
    service = _service(approved={"P1": 2})
    script = [
        [tool_call("execute_next_batch", priority="P1")],
        _final_from_status(service, executed=99),
        _final_from_status(service),
    ]
    outcome = run_executor(make_runner(script), service, _request(service))
    assert outcome.summary.tests_executed == 2
    assert "tests_executed=2" in llm.prompts[-1]


def test_tool_call_budget_is_enforced(make_runner) -> None:
    service = _service(approved={"P1": 30})
    script = [
        [tool_call("execute_next_batch", priority="P1")],
        [tool_call("execute_next_batch", priority="P1")],
        [tool_call("execute_next_batch", priority="P1")],  # over the budget of 2
        _final_from_status(service, stop="tool_call_limit"),
    ]
    runner = make_runner(script, execution_max_tool_calls=2, execution_batch_size=5)
    outcome = run_executor(runner, service, _request(service))
    assert [c[0] for c in service.calls].count("execute_next_batch") == 2
    assert outcome.tool_calls[-1]["outcome"] == "call_limit"
    assert outcome.summary.stop_reason == "tool_call_limit"


def test_repeated_identical_calls_really_execute(make_runner) -> None:
    """CrewAI's default tool cache would replay the first result; ours never caches."""
    service = _service(approved={"P1": 4})
    script = [
        [tool_call("execute_next_batch", priority="P1")],
        [tool_call("execute_next_batch", priority="P1")],
        _final_from_status(service),
    ]
    run_executor(make_runner(script, execution_batch_size=2), service, _request(service))
    assert service.status(SCAN).executed == 4


def test_nothing_to_execute_skips_the_agent(make_runner, llm) -> None:
    service = _service(approved={})
    outcome = run_executor(make_runner([]), service, _request(service))
    assert outcome.used_agent is False
    assert outcome.summary.stop_reason == "nothing_to_execute"
    assert llm.calls == []
