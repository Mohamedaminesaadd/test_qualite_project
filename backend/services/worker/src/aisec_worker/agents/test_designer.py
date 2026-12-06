"""Agent 3: Test Scenario Generator Agent (Security Test Designer).

Input   ``TestDesignInput``: endpoints, their risks, catalogue technique views,
        auth profile names, and a per-endpoint test cap.
Output  ``TestPlan``: non-destructive ``TestCaseSpec``s.
Tools   none.

Guardrail: unique refs; every test targets a known endpoint and a risk raised
for it; the technique is one offered from the catalogue; and, when the catalogue
is supplied, the full deterministic catalogue check runs here for early
feedback. The Payload Validator runs it again as the authority.
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Mapping
from typing import Any

from aisec_worker.agents.base import AgentDefinition, AgentRunner, PromptParts, toolkit_for
from aisec_worker.agents.tools.context import ToolContext
from aisec_worker.agents.untrusted import sanitize_text, to_prompt_json
from aisec_worker.catalogue import SafeTestingCatalogue
from aisec_worker.contracts.test_plan import TestDesignInput, TestPlan

PLACEHOLDER_RULES = (
    "The only placeholders allowed in values are {{CANARY_URL}} (the lab canary, the only URL "
    "a test may contain), {{MARKER}} (a harmless reflection marker) and "
    "{{OBJECT_ID_OF:<profile>}} (an object owned by another auth profile)."
)
_MAX_ERRORS = 8


def applicable_techniques(data: TestDesignInput) -> list[dict[str, Any]]:
    """For every (endpoint, raised risk): the offered techniques that can apply to it.

    Deterministic narrowing computed from the catalogue (same category, the endpoint's
    method allowed), so the model chooses among valid combinations instead of matching
    methods itself. An empty list means: design no test for that pair. The guardrail and the
    catalogue check still verify every test.
    """
    endpoints = {e.ref: e for e in data.endpoints}
    rows = []
    for ref, category in sorted({(r.endpoint_ref, r.category) for r in data.risks}):
        endpoint = endpoints.get(ref)
        if endpoint is None:
            continue
        rows.append(
            {
                "endpoint_ref": sanitize_text(ref, 12),
                "method": endpoint.method,
                "category": category.value,
                "technique_ids": [
                    t.id
                    for t in data.techniques
                    if t.category == category and endpoint.method in t.methods
                ],
            }
        )
    return rows


def render(data: TestDesignInput) -> PromptParts:
    techniques = json.dumps(
        [t.model_dump(mode="json") for t in data.techniques], separators=(",", ":")
    )
    trusted = {
        "techniques_json": techniques,
        "applicable_json": json.dumps(applicable_techniques(data), separators=(",", ":")),
        "auth_profiles": ", ".join(sanitize_text(p, 40) for p in data.auth_profiles),
        "max_tests": str(data.max_tests_per_endpoint),
        "placeholders": PLACEHOLDER_RULES,
    }
    untrusted = {
        "endpoints_json": to_prompt_json(data.endpoints, max_chars=10_000, what="Endpoints"),
        "risks_json": to_prompt_json(data.risks, max_chars=6_000, what="Risks"),
    }
    return trusted, untrusted


def check(data: TestDesignInput, out: TestPlan, extras: Mapping[str, Any]) -> list[str]:
    endpoints = {e.ref: e for e in data.endpoints}
    techniques = {t.id: t for t in data.techniques}
    risk_pairs = {(r.endpoint_ref, r.category) for r in data.risks}
    catalogue: SafeTestingCatalogue | None = extras.get("catalogue")
    errors: list[str] = []

    refs = [t.ref for t in out.test_cases]
    if dupes := sorted(r for r, n in Counter(refs).items() if n > 1):
        errors.append(f"Test refs must be unique: {dupes}.")
    per_endpoint = Counter(t.endpoint_ref for t in out.test_cases)
    for ref, count in per_endpoint.items():
        if count > data.max_tests_per_endpoint:
            errors.append(f"{ref} has {count} tests; the maximum is {data.max_tests_per_endpoint}.")

    for test in out.test_cases:
        endpoint = endpoints.get(test.endpoint_ref)
        if endpoint is None:
            errors.append(f"{test.ref}: endpoint {test.endpoint_ref} does not exist.")
            continue
        if test.technique_id not in techniques:
            errors.append(
                f"{test.ref}: technique {test.technique_id!r} is not in the allowed list."
            )
            continue
        if (test.endpoint_ref, test.category) not in risk_pairs:
            errors.append(
                f"{test.ref}: no {test.category.code} risk was raised for {test.endpoint_ref}; "
                "test only the listed risks."
            )
        if catalogue is not None:
            decision = catalogue.check(test, endpoint, data.auth_profiles)
            if not decision.allowed:
                errors.append(f"{test.ref}: " + "; ".join(decision.reasons[:3]) + ".")
    return errors[:_MAX_ERRORS]


TEST_DESIGNER: AgentDefinition[TestDesignInput, TestPlan] = AgentDefinition(
    key="test_designer",
    title="Test Scenario Generator Agent",
    input_model=TestDesignInput,
    output_model=TestPlan,
    temperature=0.3,
    render=render,
    check=check,
    error_handling=(
        "Invalid input (no techniques, no profiles, oversized batch) -> AgentInputError.",
        "Unknown endpoint/technique, untested risk mismatch, cap exceeded or any catalogue "
        "violation (URL, unknown placeholder, destructive payload, wrong method, unknown "
        "parameter) -> guardrail feedback and bounded retry -> GuardrailRejectedError.",
        "A plan is only a proposal: nothing is executable before the Payload Validator.",
    ),
)


def design_tests(
    runner: AgentRunner,
    catalogue: SafeTestingCatalogue,
    data: TestDesignInput,
    *,
    preflight: bool = True,
    tool_context: ToolContext | None = None,
) -> TestPlan:
    return runner.run(
        TEST_DESIGNER,
        data,
        tools=toolkit_for(TEST_DESIGNER.key, tool_context),
        extras={"catalogue": catalogue},
        preflight=preflight,
    ).output
