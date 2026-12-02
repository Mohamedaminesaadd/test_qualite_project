"""Cross-cutting permission guarantees for all seven agents."""

from __future__ import annotations

import ast
import dataclasses
import re
from pathlib import Path

import pytest
from crewai import Crew, Process, Task
from crewai.tools import BaseTool

import aisec_worker
from aisec_worker.agents.permissions import (
    EXECUTOR_TOOLS,
    PROFILES,
    READ_ONLY_TOOLS,
    verify_agent,
    verify_crew,
)
from aisec_worker.agents.recon import RECON
from aisec_worker.agents.registry import AGENTS
from aisec_worker.agents.tools.execution import ExecutionToolContext, build_execution_tools
from aisec_worker.agents.tools.toolkit import build_toolkit
from aisec_worker.contracts.recon import ReconInput
from aisec_worker.errors import PermissionViolationError
from aisec_worker.execution import SimulatedExecutionService
from support.builders import shop_digest
from support.fake_llm import ScriptedLLM

SRC = Path(aisec_worker.__file__).resolve().parent


def _executor_tools():
    service = SimulatedExecutionService(scan_id="s1", approved={"P1": 1})
    return build_execution_tools(
        ExecutionToolContext(service=service, scan_id="s1", batch_size=1, max_calls=1)
    )


class ShellTool(BaseTool):
    name: str = "shell"
    description: str = "Run a shell command"

    def _run(self, command: str) -> str:  # pragma: no cover - never executed
        raise AssertionError("must never run")


def test_seven_agents_and_only_the_executor_has_side_effecting_tools() -> None:
    assert list(AGENTS) == [
        "recon", "security_analyst", "test_designer", "payload_validator",
        "executor", "result_analyzer", "report_generator",
    ]  # fmt: skip
    for key, definition in AGENTS.items():
        profile = definition.profile
        if key == "executor":
            assert profile.allowed_tools == EXECUTOR_TOOLS
            assert profile.network == "execution_service_only"
        else:
            assert profile.allowed_tools <= READ_ONLY_TOOLS
            assert not profile.allowed_tools & EXECUTOR_TOOLS
            assert profile.network in ("none", "gateway_read_only")
    assert AGENTS["report_generator"].profile.allowed_tools == frozenset()


def test_profiles_cannot_be_modified_at_runtime() -> None:
    with pytest.raises(TypeError):
        PROFILES["recon"] = PROFILES["executor"]  # type: ignore[index]
    with pytest.raises(dataclasses.FrozenInstanceError):
        PROFILES["recon"].allowed_tools = EXECUTOR_TOOLS  # type: ignore[misc]


def test_every_runner_built_agent_matches_its_profile(make_runner, tool_context) -> None:
    runner = make_runner([])
    for key, definition in AGENTS.items():
        tools = _executor_tools() if key == "executor" else build_toolkit(key, tool_context)
        agent = runner.build_agent(definition, tools)
        assert agent.allow_delegation is False and agent.allow_code_execution is False
        assert agent.cache is False
        assert {t.name for t in agent.tools} == set(definition.profile.allowed_tools)
        assert all(t.owner_key == key for t in agent.tools)


def test_executor_tools_cannot_be_given_to_another_agent(make_runner) -> None:
    with pytest.raises(PermissionViolationError, match="not allowed for recon"):
        make_runner([]).build_agent(RECON, _executor_tools())


def test_foreign_tools_are_refused(make_runner) -> None:
    agent = make_runner([]).build_agent(RECON)
    agent.tools = [ShellTool()]
    with pytest.raises(PermissionViolationError, match="not a ScanBoundTool"):
        verify_agent(agent, RECON.profile)


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("allow_delegation", True, "allow_delegation must be False"),
        ("allow_code_execution", True, "allow_code_execution must be False"),
        ("cache", True, "cache must be False"),
        ("mcps", ["https://mcp.example/sse"], "mcps must be empty"),
        ("apps", ["gmail"], "apps must be empty"),
    ],
)
def test_capability_escalation_on_a_live_agent_is_refused(
    make_runner, field, value, message
) -> None:
    agent = make_runner([]).build_agent(RECON)
    setattr(agent, field, value)  # a later change to a live agent (no re-validation happens)
    with pytest.raises(PermissionViolationError, match=message):
        verify_agent(agent, RECON.profile)


def test_tool_added_after_construction_blocks_the_run_before_any_llm_call(make_runner, llm) -> None:
    runner = make_runner(["{}"])
    original_build = runner.build_agent

    def tampering_build(definition, tools=()):
        agent = original_build(definition, tools)
        agent.tools.append(ShellTool())  # e.g. a later code change that "just adds a tool"
        return agent

    runner.build_agent = tampering_build  # type: ignore[method-assign]
    with pytest.raises(PermissionViolationError):
        runner.run(RECON, ReconInput(source_name="x", digest=shop_digest()))
    assert llm.calls == []


def test_remote_llm_endpoint_is_refused(make_runner) -> None:
    agent = make_runner([]).build_agent(RECON)
    object.__setattr__(agent, "llm", ScriptedLLM(model="x", base_url="https://api.openai.com/v1"))
    with pytest.raises(PermissionViolationError, match="not local"):
        verify_agent(agent, RECON.profile)


def test_hierarchical_or_planning_crews_are_refused(make_runner) -> None:
    runner = make_runner([])
    agent = runner.build_agent(RECON)
    task = Task(description="d", expected_output="e", agent=agent)
    crew = Crew(agents=[agent], tasks=[task], process=Process.sequential, cache=False)
    verify_crew(crew, [(agent, RECON.profile)])  # baseline passes
    object.__setattr__(crew, "process", Process.hierarchical)
    with pytest.raises(PermissionViolationError, match="sequential"):
        verify_crew(crew, [(agent, RECON.profile)])
    object.__setattr__(crew, "process", Process.sequential)
    object.__setattr__(crew, "planning", True)
    with pytest.raises(PermissionViolationError, match="planning"):
        verify_crew(crew, [(agent, RECON.profile)])


def test_unprofiled_agents_get_no_tools(make_runner) -> None:
    runner = make_runner([])
    agent = runner.build_agent(AGENTS["executor"], _executor_tools())
    crew = Crew(
        agents=[agent], tasks=[Task(description="d", expected_output="e", agent=agent)], cache=False
    )
    with pytest.raises(PermissionViolationError):
        verify_crew(crew)  # no assignment -> strictest profile -> tools refused


def _imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module)
    return names


_NETWORK_USE = re.compile(
    r"\bhttpx\.(Client|AsyncClient|get|post|put|patch|delete|request|stream)\b"
    r"|\brequests\.|\burlopen\(|\bsocket\.(socket|create_connection)\(|\baiohttp\.|\bhttp\.client\."
)


def test_source_has_no_invisible_or_bidi_control_characters() -> None:
    """Trojan Source guard: code must read the same to reviewers and to Python."""
    import unicodedata

    roots = [SRC, SRC.parents[1] / "tests"]
    for path in (p for root in roots for p in root.rglob("*") if p.suffix in {".py", ".yaml"}):
        for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            bad = [hex(ord(c)) for c in line if unicodedata.category(c) == "Cf"]
            assert not bad, f"{path.name}:{lineno} contains invisible characters {bad}"


def test_source_has_no_shell_execution_or_unrestricted_network_tools() -> None:
    """Static guarantee: no shell, no third-party agent tools, network clients only where audited.

    Importing exception types (e.g. ``httpx.ConnectError`` in errors.py) is fine; opening a
    client or socket is allowed only in the Ollama health client, the gateway client and the
    controlled lab executor.
    """
    network_allowed = {
        SRC / "llm" / "ollama.py",
        SRC / "execution" / "gateway_client.py",
        SRC / "enforcement" / "executor.py",  # the ControlledHttpExecutor (docs/SECURITY.md)
        SRC / "zap" / "client.py",  # allowlisted ZAP API + proxy channel (docs/LAB.md)
    }
    for path in SRC.rglob("*.py"):
        imports = _imports(path)
        text = path.read_text(encoding="utf-8")
        rel = path.relative_to(SRC)
        assert not imports & {"subprocess", "pty", "pexpect", "paramiko"}, f"shell access in {rel}"
        assert "os.system" not in text and "os.popen" not in text, f"shell access in {rel}"
        assert not any(m.startswith("crewai_tools") for m in imports), f"crewai_tools in {rel}"
        assert not imports & {"requests", "aiohttp", "urllib.request"}, f"HTTP library in {rel}"
        if _NETWORK_USE.search(text):
            assert path in network_allowed, f"network client used in {rel}"
