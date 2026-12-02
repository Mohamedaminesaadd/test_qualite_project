"""Behaviour shared by all six specialised tools, and their CrewAI integration."""

from __future__ import annotations

import json
from typing import Any

import pytest
import structlog

from aisec_worker.agents.base import AgentRunner
from aisec_worker.agents.permissions import READ_ONLY_TOOLS
from aisec_worker.agents.recon import run_recon
from aisec_worker.agents.security_analyst import SECURITY_ANALYST, assess_risks
from aisec_worker.agents.tools.common import ContextTool
from aisec_worker.agents.tools.context import ToolContext
from aisec_worker.agents.tools.endpoint_analysis import EndpointAnalysisTool
from aisec_worker.agents.tools.toolkit import TOOL_CLASSES, build_toolkit
from aisec_worker.contracts.analysis import SecurityAnalysisInput
from aisec_worker.errors import ConfigurationError, PermissionViolationError
from aisec_worker.llm.factory import LLMFactory
from support.builders import (
    inventory_from_digest,
    lab_scope,
    make_tool_context,
    shop_digest,
    shop_endpoints,
)
from support.fake_llm import ScriptedLLM, ScriptedProvider, tool_call

MINIMAL_ARGS: dict[str, dict[str, Any]] = {
    "openapi_parser": {"spec_id": "shop", "view": "overview"},
    "endpoint_analysis": {"endpoint_ref": "E02"},
    "safe_test_catalog": {"action": "list"},
    "security_policy": {
        "target_id": "lab-shop",
        "endpoint_ref": "E02",
        "category": "API3",
        "technique_id": "api3.excessive_data_exposure_review",
        "auth_profile": "user_a",
        "detectors": ["data_exposure"],
    },
    "evidence_analysis": {"evidence_ref": "X02"},
    "zap_results": {},
}
FORBIDDEN_ARG_NAMES = {
    "url", "uri", "host", "hostname", "file", "filename", "filepath", "path",
    "command", "cmd", "shell", "query_url", "base_url", "spec_content",
}  # fmt: skip


def _all_tools(ctx: ToolContext) -> list[ContextTool]:
    return [cls(owner_key="test").bind(ctx) for cls in TOOL_CLASSES.values()]


def test_six_tools_are_registered_as_separate_modules() -> None:
    assert set(TOOL_CLASSES) == READ_ONLY_TOOLS
    modules = {cls.__module__ for cls in TOOL_CLASSES.values()}
    assert len(modules) == 6


@pytest.mark.parametrize("name", sorted(MINIMAL_ARGS))
def test_every_tool_succeeds_on_minimal_valid_input(tool_context, name) -> None:
    tool = TOOL_CLASSES[name](owner_key="test").bind(tool_context)
    out = tool.invoke(MINIMAL_ARGS[name])
    assert out.ok, out.error
    assert isinstance(out.data, tool.output_model)  # typed output model
    json.loads(tool._run(**MINIMAL_ARGS[name]))  # CrewAI path returns valid JSON


def test_argument_schemas_are_strict_and_carry_no_network_or_file_inputs(tool_context) -> None:
    for tool in _all_tools(tool_context):
        schema = tool.args_schema.model_json_schema()
        assert schema.get("additionalProperties") is False, tool.name
        props = {
            **schema.get("properties", {}),
            **{
                k: v
                for d in schema.get("$defs", {}).values()
                for k, v in d.get("properties", {}).items()
            },
        }
        assert not FORBIDDEN_ARG_NAMES & set(props), (tool.name, FORBIDDEN_ARG_NAMES & set(props))
        for name, prop in props.items():
            options = prop.get("anyOf", [prop])
            for option in options:
                if option.get("type") == "string":
                    assert {"maxLength", "pattern", "enum"} & set(option), (
                        f"{tool.name}.{name} unbounded"
                    )


def test_tools_refuse_to_bind_outside_an_approved_scope() -> None:
    for status in ("revoked", "pending", "expired"):
        with pytest.raises(ConfigurationError, match="approved lab scope"):
            make_tool_context(scope=lab_scope(status=status))
    with pytest.raises(ConfigurationError, match="approved lab scope"):
        make_tool_context(scope=lab_scope(hours_left=-1))


def test_every_tool_stops_when_authorization_is_revoked_mid_run(tool_context) -> None:
    tools = _all_tools(tool_context)
    tool_context.authorizations.replace(
        tool_context.scope.authorization.model_copy(update={"status": "revoked"})
    )
    for tool in tools:
        out = tool.invoke(MINIMAL_ARGS[tool.name])
        assert not out.ok and out.error.code == "authorization_inactive", tool.name


def test_call_budget_per_tool() -> None:
    ctx = make_tool_context(max_calls_per_tool=2)
    tool = EndpointAnalysisTool(owner_key="security_analyst").bind(ctx)
    assert tool.invoke({"endpoint_ref": "E02"}).ok and tool.invoke({"endpoint_ref": "E01"}).ok
    third = tool.invoke({"endpoint_ref": "E04"})
    assert not third.ok and third.error.code == "call_limit"
    assert ctx.call_counts == {"endpoint_analysis": 2}


def test_internal_errors_are_contained_and_logged(tool_context, monkeypatch) -> None:
    tool = EndpointAnalysisTool(owner_key="security_analyst").bind(tool_context)

    def boom(_ep):  # type: ignore[no-untyped-def]
        raise RuntimeError("secret internal detail")

    monkeypatch.setattr("aisec_worker.agents.tools.endpoint_analysis.characterize", boom)
    with structlog.testing.capture_logs() as logs:
        out = tool.invoke({"endpoint_ref": "E02"})
    assert not out.ok and out.error.code == "internal_error"
    assert "secret internal detail" not in out.error.message
    assert any(e["event"] == "tool.internal_error" for e in logs)


def test_every_call_is_logged_without_argument_values(tool_context) -> None:
    tool = EndpointAnalysisTool(owner_key="security_analyst").bind(tool_context)
    with structlog.testing.capture_logs() as logs:
        tool.invoke({"endpoint_ref": "E02"})
        tool.invoke({"endpoint_ref": "E99"})
    calls = [e for e in logs if e["event"] == "tool.call"]
    assert [c["outcome"] for c in calls] == ["ok", "out_of_scope"]
    assert all(c["tool"] == "endpoint_analysis" and c["scan_id"] == "scan-001" for c in calls)
    assert all("E02" not in json.dumps(c, default=str) for c in calls)  # names only, no values


def test_toolkit_issues_profile_tools_to_their_owner(tool_context) -> None:
    tools = build_toolkit("result_analyzer", tool_context)
    assert {t.name for t in tools} == {"evidence_analysis", "zap_results"}
    assert {t.owner_key for t in tools} == {"result_analyzer"}
    assert build_toolkit("report_generator", tool_context) == []
    with pytest.raises(ConfigurationError, match="build_execution_tools"):
        build_toolkit("executor", tool_context)


def _runner(llm: ScriptedLLM, make_settings) -> AgentRunner:  # type: ignore[no-untyped-def]
    return AgentRunner(
        make_settings(model="scripted:test"),
        LLMFactory(ScriptedProvider(llm), default_model="scripted:test"),
    )


def test_tools_issued_to_one_agent_cannot_be_used_by_another(tool_context, make_settings) -> None:
    runner = _runner(ScriptedLLM(model="scripted:test"), make_settings)
    with pytest.raises(PermissionViolationError):
        runner.build_agent(SECURITY_ANALYST, build_toolkit("recon", tool_context))


def test_security_analyst_uses_endpoint_analysis_through_crewai(
    tool_context, make_settings
) -> None:
    llm = ScriptedLLM(model="scripted:test")
    answer = json.dumps({
        "risks": [{"endpoint_ref": "E02", "category": "API1:2023 Broken Object Level Authorization",
                   "title": "IDOR", "likelihood": "high", "impact": "high", "priority": "P1",
                   "rationale": "Tool reported an object id in the path.",
                   "evidence": "object_identifier_params: id"}],
        "summary": "One authenticated user endpoint.",
    })  # fmt: skip
    llm.script = [[tool_call("endpoint_analysis", endpoint_ref="E02")], answer]
    out = assess_risks(
        _runner(llm, make_settings),
        SecurityAnalysisInput(endpoints=[e for e in shop_endpoints() if e.ref == "E02"]),
        tool_context=tool_context,
    )
    assert out.risks[0].category.code == "API1:2023"
    assert tool_context.call_counts == {"endpoint_analysis": 1}
    assert llm.calls[0]["tools"] == ["endpoint_analysis"]  # offered to the model
    assert "read-only tools bound to this authorized lab scan: endpoint_analysis" in llm.prompts[0]
    assert '"object_identifier_params":["id"]' in llm.prompts[1]  # tool output reached the model


def test_recon_uses_openapi_parser_through_crewai(tool_context, make_settings) -> None:
    digest = shop_digest()
    llm = ScriptedLLM(model="scripted:test")
    llm.script = [
        [tool_call("openapi_parser", spec_id="shop", view="operation", operation_ref="E02")],
        inventory_from_digest(digest).model_dump_json(),
    ]
    inventory = run_recon(
        _runner(llm, make_settings), digest, source_name="shop", tool_context=tool_context
    )
    assert len(inventory.endpoints) == 5
    assert tool_context.call_counts == {"openapi_parser": 1}
