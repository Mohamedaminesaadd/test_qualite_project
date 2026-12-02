"""Assembling each agent's tools from its frozen security profile.

``build_toolkit("result_analyzer", ctx)`` returns exactly the tools listed in
that agent's profile, issued to that agent (``owner_key``) and bound to the
run's ``ToolContext``. Tool *classes* are registered here once; which agent gets
which tool is decided only by ``agents/permissions.py`` and enforced again by
the permission check before every run.
"""

from __future__ import annotations

from types import MappingProxyType

from aisec_worker.agents.permissions import EXECUTOR_TOOLS, profile_for
from aisec_worker.agents.tools.common import ContextTool
from aisec_worker.agents.tools.context import ToolContext
from aisec_worker.agents.tools.endpoint_analysis import EndpointAnalysisTool
from aisec_worker.agents.tools.evidence_analysis import EvidenceAnalysisTool
from aisec_worker.agents.tools.openapi_parser import OpenAPIParserTool
from aisec_worker.agents.tools.safe_test_catalog import SafeTestCatalogTool
from aisec_worker.agents.tools.security_policy import SecurityPolicyTool
from aisec_worker.agents.tools.zap_results import ZAPResultsTool
from aisec_worker.errors import ConfigurationError

TOOL_CLASSES: MappingProxyType[str, type[ContextTool]] = MappingProxyType(
    {
        "openapi_parser": OpenAPIParserTool,
        "endpoint_analysis": EndpointAnalysisTool,
        "safe_test_catalog": SafeTestCatalogTool,
        "security_policy": SecurityPolicyTool,
        "evidence_analysis": EvidenceAnalysisTool,
        "zap_results": ZAPResultsTool,
    }
)


def build_toolkit(agent_key: str, ctx: ToolContext) -> list[ContextTool]:
    profile = profile_for(agent_key)
    if profile.allowed_tools & EXECUTOR_TOOLS:
        raise ConfigurationError(
            "the executor's tools are built with build_execution_tools "
            "(they need an ExecutionService)"
        )
    unknown = profile.allowed_tools - set(TOOL_CLASSES)
    if unknown:
        raise ConfigurationError(
            f"profile {agent_key!r} lists unregistered tools {sorted(unknown)}"
        )
    return [
        TOOL_CLASSES[name](owner_key=agent_key).bind(ctx) for name in sorted(profile.allowed_tools)
    ]
