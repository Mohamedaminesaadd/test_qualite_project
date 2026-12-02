"""Agent 2: Security Analyst Agent (API Security Specialist).

Input   ``SecurityAnalysisInput``: inventory endpoints (batch) and allowed categories.
Output  ``RiskAssessment``: OWASP API Top 10 (2023) risks with evidence and priority.
Tools   none.

Guardrail: endpoint refs exist; categories are allowed; no duplicate
(endpoint, category); high likelihood with critical impact is P1.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from aisec_worker.agents.base import AgentDefinition, AgentRunner, PromptParts, toolkit_for
from aisec_worker.agents.tools.context import ToolContext
from aisec_worker.agents.untrusted import to_prompt_json
from aisec_worker.contracts.analysis import RiskAssessment, SecurityAnalysisInput

_MAX_ERRORS = 8


def render(data: SecurityAnalysisInput) -> PromptParts:
    categories = "\n".join(f"- {c.value}: {c.hint}" for c in data.allowed_categories)
    return (
        {"owasp_categories": categories},
        {
            "endpoints_json": to_prompt_json(
                data.endpoints, max_chars=14_000, what="Inventory batch"
            )
        },
    )


def check(
    data: SecurityAnalysisInput, out: RiskAssessment, _extras: Mapping[str, Any]
) -> list[str]:
    refs = {e.ref for e in data.endpoints}
    allowed = set(data.allowed_categories)
    errors: list[str] = []
    pairs: set[tuple[str, str]] = set()
    for risk in out.risks:
        if risk.endpoint_ref not in refs:
            errors.append(
                f"endpoint_ref {risk.endpoint_ref} does not exist; use only {sorted(refs)}."
            )
        if risk.category not in allowed:
            errors.append(f"category {risk.category.code} is not allowed here.")
        pair = (risk.endpoint_ref, risk.category.value)
        if pair in pairs:
            errors.append(f"{risk.endpoint_ref} lists {risk.category.code} twice; merge them.")
        pairs.add(pair)
        if risk.likelihood == "high" and risk.impact == "critical" and risk.priority != "P1":
            errors.append(f"{risk.endpoint_ref}/{risk.category.code}: high x critical must be P1.")
    return errors[:_MAX_ERRORS]


SECURITY_ANALYST: AgentDefinition[SecurityAnalysisInput, RiskAssessment] = AgentDefinition(
    key="security_analyst",
    title="Security Analyst Agent",
    input_model=SecurityAnalysisInput,
    output_model=RiskAssessment,
    temperature=0.2,
    render=render,
    check=check,
    error_handling=(
        "Invalid or oversized inventory batch -> AgentInputError.",
        "Unknown endpoint, disallowed category, duplicate risk or inconsistent priority -> "
        "guardrail feedback and bounded retry -> GuardrailRejectedError.",
        "LLM failures -> typed LLM errors via the crew runner.",
    ),
)


def assess_risks(
    runner: AgentRunner,
    data: SecurityAnalysisInput,
    *,
    preflight: bool = True,
    tool_context: ToolContext | None = None,
) -> RiskAssessment:
    tools = toolkit_for(SECURITY_ANALYST.key, tool_context)
    return runner.run(SECURITY_ANALYST, data, tools=tools, preflight=preflight).output
