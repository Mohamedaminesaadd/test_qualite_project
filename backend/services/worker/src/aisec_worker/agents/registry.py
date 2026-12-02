"""The seven specialised agents, in pipeline order (read-only registry)."""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType
from typing import Any

from aisec_worker.agents.base import AgentDefinition
from aisec_worker.agents.executor import EXECUTOR
from aisec_worker.agents.payload_validator import PAYLOAD_VALIDATOR
from aisec_worker.agents.recon import RECON
from aisec_worker.agents.report_generator import REPORT_GENERATOR
from aisec_worker.agents.result_analyzer import RESULT_ANALYZER
from aisec_worker.agents.security_analyst import SECURITY_ANALYST
from aisec_worker.agents.test_designer import TEST_DESIGNER

AGENTS: Mapping[str, AgentDefinition[Any, Any]] = MappingProxyType(
    {
        d.key: d
        for d in (
            RECON,
            SECURITY_ANALYST,
            TEST_DESIGNER,
            PAYLOAD_VALIDATOR,
            EXECUTOR,
            RESULT_ANALYZER,
            REPORT_GENERATOR,
        )
    }
)


def describe_all() -> list[dict[str, Any]]:
    return [d.describe() for d in AGENTS.values()]
