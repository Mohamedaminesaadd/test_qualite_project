"""Frozen security profiles for every agent and the checks that enforce them.

Each profile is the single source of truth for what an agent may do. It is a
frozen dataclass inside a read-only mapping, so no code path, agent or tool can
widen another agent's permissions at runtime. ``verify_agent`` and
``verify_crew`` compare the *actual* CrewAI objects against these profiles
immediately before every kickoff, so a profile change applied to a live agent
(an added tool, delegation switched on, an MCP server attached) is refused
instead of executed.

Invariants for every agent:
* no delegation: agents cannot instruct each other or borrow each other's tools.
* no code execution, no MCP servers, no platform apps, no A2A, no knowledge
  sources, no skills, no multimodal tools, no separate function-calling LLM.
* no tool-result cache (tools may have side effects).
* tools must be ``ScanBoundTool`` instances issued to *this* agent and listed
  in its profile. Reasoning agents get only read-only, deterministic tools bound
  to the approved lab scope. Only the Executor's tools have side effects, and
  they reach nothing but the execution service. The Report Generator has none.
* the LLM endpoint, if it has one, must be local.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Literal
from urllib.parse import urlsplit

from aisec_worker.agents.tools.base import ScanBoundTool
from aisec_worker.config import _is_local_host
from aisec_worker.errors import PermissionViolationError

if TYPE_CHECKING:
    from crewai import Agent, Crew

EXECUTOR_TOOLS = frozenset(
    {"execute_next_batch", "get_execution_status", "retry_failed", "pause_execution"}
)
# Read-only, deterministic tools (agents/tools/*.py); none performs network I/O itself.
READ_ONLY_TOOLS = frozenset(
    {
        "openapi_parser",
        "endpoint_analysis",
        "safe_test_catalog",
        "security_policy",
        "evidence_analysis",
        "zap_results",
    }
)


@dataclass(frozen=True, slots=True)
class AgentSecurityProfile:
    key: str
    allowed_tools: frozenset[str]
    network: Literal["none", "gateway_read_only", "execution_service_only"]
    max_iter: int
    max_tool_calls: int = 0
    max_rpm: int = 30

    def describe(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "allowed_tools": sorted(self.allowed_tools),
            "network": self.network,
            "max_iter": self.max_iter,
            "max_tool_calls": self.max_tool_calls,
            "side_effects": bool(self.allowed_tools & EXECUTOR_TOOLS),
            "delegation": False,
            "code_execution": False,
        }


def _reasoning(
    key: str,
    tools: frozenset[str] = frozenset(),
    *,
    network: Literal["none", "gateway_read_only"] = "none",
) -> AgentSecurityProfile:
    if not tools <= READ_ONLY_TOOLS:  # reasoning agents never get side-effecting tools
        raise ValueError(f"reasoning agent {key!r} may only hold read-only tools: {sorted(tools)}")
    return AgentSecurityProfile(
        key=key,
        allowed_tools=tools,
        network=network,
        max_iter=10 if tools else 3,  # each tool call is one agent iteration
        max_tool_calls=10 if tools else 0,
    )


PROFILES: Mapping[str, AgentSecurityProfile] = MappingProxyType(
    {
        "recon": _reasoning("recon", frozenset({"openapi_parser"})),
        "security_analyst": _reasoning("security_analyst", frozenset({"endpoint_analysis"})),
        "test_designer": _reasoning(
            "test_designer", frozenset({"safe_test_catalog", "security_policy"})
        ),
        "payload_validator": _reasoning(
            "payload_validator", frozenset({"safe_test_catalog", "security_policy"})
        ),
        "executor": AgentSecurityProfile(
            key="executor",
            allowed_tools=EXECUTOR_TOOLS,
            network="execution_service_only",
            max_iter=15,
            max_tool_calls=12,
        ),
        "result_analyzer": _reasoning(
            "result_analyzer",
            frozenset({"evidence_analysis", "zap_results"}),
            network="gateway_read_only",  # ZAP alerts relayed by the gateway (GET only)
        ),
        "report_generator": _reasoning("report_generator"),
        # Demo crew from the infrastructure step (no tools).
        "api_analyst": _reasoning("api_analyst"),
    }
)

# Agent fields that would hand an agent extra capabilities if set.
_CAPABILITY_FIELDS = ("mcps", "apps", "a2a", "knowledge_sources", "knowledge", "skills")
_FORBIDDEN_TRUE_FLAGS = ("allow_delegation", "allow_code_execution", "multimodal", "cache")


def profile_for(key: str) -> AgentSecurityProfile:
    try:
        return PROFILES[key]
    except KeyError as exc:
        raise PermissionViolationError(f"No security profile for agent {key!r}") from exc


def _llm_violations(agent: Agent) -> list[str]:
    base_url = getattr(agent.llm, "base_url", None)
    if isinstance(base_url, str) and base_url:
        host = urlsplit(base_url).hostname or ""
        if not _is_local_host(host):
            return [f"LLM endpoint {host!r} is not local"]
    return []


def agent_violations(agent: Agent, profile: AgentSecurityProfile) -> list[str]:
    problems: list[str] = []
    for flag in _FORBIDDEN_TRUE_FLAGS:
        if getattr(agent, flag, False):
            problems.append(f"{flag} must be False")
    for field in _CAPABILITY_FIELDS:
        if getattr(agent, field, None):
            problems.append(f"{field} must be empty")
    if getattr(agent, "function_calling_llm", None) is not None:
        problems.append("function_calling_llm must not be set")
    if agent.max_iter > profile.max_iter:
        problems.append(f"max_iter {agent.max_iter} exceeds profile limit {profile.max_iter}")

    for tool in agent.tools or []:
        name = getattr(tool, "name", type(tool).__name__)
        if not isinstance(tool, ScanBoundTool):
            problems.append(f"tool {name!r} is not a ScanBoundTool")
            continue
        if name not in profile.allowed_tools:
            problems.append(f"tool {name!r} is not allowed for {profile.key}")
        if tool.owner_key != profile.key:
            problems.append(f"tool {name!r} was issued to {tool.owner_key!r}, not {profile.key!r}")
    problems.extend(_llm_violations(agent))
    return problems


def verify_agent(agent: Agent, profile: AgentSecurityProfile) -> None:
    problems = agent_violations(agent, profile)
    if problems:
        raise PermissionViolationError(
            f"Agent {profile.key!r} violates its security profile: " + "; ".join(problems)
        )


_NO_TOOLS = AgentSecurityProfile(
    key="<unprofiled>", allowed_tools=frozenset(), network="none", max_iter=25
)


def verify_crew(
    crew: Crew, assignments: Sequence[tuple[Agent, AgentSecurityProfile]] | None = None
) -> None:
    """Check crew-level invariants and every agent.

    Agents without an explicit assignment are held to the strictest profile (no tools).
    """
    from crewai import Process

    problems: list[str] = []
    if crew.process != Process.sequential:
        problems.append("process must be sequential (no manager LLM routing)")
    for field in ("manager_agent", "manager_llm", "planning_llm"):
        if getattr(crew, field, None) is not None:
            problems.append(f"crew.{field} must not be set")
    for flag in ("planning", "memory", "cache"):
        if getattr(crew, flag, False):
            problems.append(f"crew.{flag} must be False")
    for field in ("knowledge_sources", "skills"):
        if getattr(crew, field, None):
            problems.append(f"crew.{field} must be empty")

    assigned = {id(agent): profile for agent, profile in assignments or []}
    for agent in crew.agents:
        profile = assigned.get(id(agent), _NO_TOOLS)
        problems.extend(f"{agent.role}: {p}" for p in agent_violations(agent, profile))  # type: ignore[arg-type]

    if problems:
        raise PermissionViolationError("Crew failed the permission check: " + "; ".join(problems))
