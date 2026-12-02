"""Agent 4: Payload Validator Agent (Security Policy Reviewer).

Input   ``PayloadValidationInput``: proposed tests, endpoints, techniques, profiles.
Output  ``ValidationReport``: one verdict per test (approve / reject / needs_human_review).
Tools   none.

``validate_test_plan`` is the complete validation step:

1. The deterministic catalogue check runs on every test. Rejected tests are
   final and never reach the agent.
2. The agent reviews only catalogue-allowed tests (a semantic second layer).
3. Code combines both: **approved only if the catalogue allows it and the
   agent approves it.** The agent cannot re-admit a rejected test or alter a
   test. The catalogue version and hash plus the test's content hash are
   recorded on every decision, so the gateway can detect later tampering.
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Mapping
from typing import Any

from aisec_worker.agents.base import AgentDefinition, AgentRunner, PromptParts, toolkit_for
from aisec_worker.agents.tools.context import ToolContext
from aisec_worker.agents.untrusted import to_prompt_json
from aisec_worker.catalogue import SafeTestingCatalogue, content_sha256
from aisec_worker.contracts.validation import (
    CatalogueDecision,
    FinalValidation,
    PayloadValidationInput,
    ValidationOutcome,
    ValidationReport,
)
from aisec_worker.errors import CatalogueError
from aisec_worker.policy.security_policy import SecurityPolicy

_MAX_ERRORS = 8


def render(data: PayloadValidationInput) -> PromptParts:
    techniques = json.dumps(
        [t.model_dump(mode="json") for t in data.techniques], separators=(",", ":")
    )
    return (
        {"techniques_json": techniques, "catalogue_label": data.catalogue_label},
        {
            "tests_json": to_prompt_json(data.test_cases, max_chars=10_000, what="Proposed tests"),
            "endpoints_json": to_prompt_json(data.endpoints, max_chars=6_000, what="Endpoints"),
        },
    )


def check(
    data: PayloadValidationInput, out: ValidationReport, _extras: Mapping[str, Any]
) -> list[str]:
    expected = {t.ref for t in data.test_cases}
    counts = Counter(v.test_ref for v in out.verdicts)
    errors: list[str] = []
    if unknown := sorted(set(counts) - expected):
        errors.append(f"Verdicts for unknown tests {unknown}; only review {sorted(expected)}.")
    if missing := sorted(expected - set(counts)):
        errors.append(f"Missing verdicts for {missing}.")
    if dupes := sorted(r for r, n in counts.items() if n > 1):
        errors.append(f"Exactly one verdict per test; duplicates for {dupes}.")
    for verdict in out.verdicts:
        approved_reason = "approved_safe" in verdict.reasons
        if verdict.verdict == "approve" and verdict.reasons != ["approved_safe"]:
            errors.append(f"{verdict.test_ref}: an approval must have reasons ['approved_safe'].")
        if verdict.verdict != "approve" and approved_reason:
            errors.append(f"{verdict.test_ref}: 'approved_safe' is only valid for approvals.")
    return errors[:_MAX_ERRORS]


PAYLOAD_VALIDATOR: AgentDefinition[PayloadValidationInput, ValidationReport] = AgentDefinition(
    key="payload_validator",
    title="Payload Validator Agent",
    input_model=PayloadValidationInput,
    output_model=ValidationReport,
    temperature=0.0,
    render=render,
    check=check,
    error_handling=(
        "Missing, invalid or tampered catalogue -> CatalogueError; nothing is approved (fail "
        "closed).",
        "Catalogue violations are final rejections and never reach the agent.",
        "Missing/duplicate/unknown verdicts or inconsistent reasons -> guardrail feedback and "
        "bounded retry -> GuardrailRejectedError (no test is approved).",
        "The agent can only reject or escalate; code computes the final status.",
    ),
)


def validate_test_plan(
    runner: AgentRunner,
    catalogue: SafeTestingCatalogue,
    data: PayloadValidationInput,
    *,
    preflight: bool = True,
    tool_context: ToolContext | None = None,
    policy: SecurityPolicy | None = None,
) -> ValidationOutcome:
    """Deterministic checks first (catalogue, or the full SecurityPolicy when a lab scope is
    given: authorized target, active authorization, category, endpoint scope, catalogue),
    then the agent's review of what remains."""
    if catalogue is None:  # defensive: never validate without the authority
        raise CatalogueError("No safe testing catalogue loaded")
    data = runner.validate_input(PAYLOAD_VALIDATOR, data)
    endpoints = {e.ref: e for e in data.endpoints}
    if policy is None and tool_context is not None:
        policy = SecurityPolicy(
            tool_context.scope,
            catalogue=catalogue,
            inventory=data.endpoints,
            authorizations=tool_context.authorizations,
            clock=tool_context.clock,
        )
    if policy is not None:
        target_id = policy.scope.target.target_id
        decisions = {}
        for t in data.test_cases:
            verdict = policy.check(target_id=target_id, test=t)
            decisions[t.ref] = CatalogueDecision(
                test_ref=t.ref,
                allowed=verdict.allowed,
                rule_ids=sorted({v.rule_id for v in verdict.violations}),
                reasons=[v.message for v in verdict.violations],
            )
    else:
        decisions = {
            t.ref: catalogue.check(t, endpoints.get(t.endpoint_ref), data.auth_profiles)
            for t in data.test_cases
        }
    allowed = [t for t in data.test_cases if decisions[t.ref].allowed]

    verdicts = {}
    if allowed:
        review_input = PayloadValidationInput(
            test_cases=allowed,
            endpoints=[e for e in data.endpoints if e.ref in {t.endpoint_ref for t in allowed}],
            techniques=catalogue.views({t.technique_id for t in allowed}),
            auth_profiles=data.auth_profiles,
            catalogue_label=f"{catalogue.id} version {catalogue.version}",
        )
        report = runner.run(
            PAYLOAD_VALIDATOR,
            review_input,
            tools=toolkit_for(PAYLOAD_VALIDATOR.key, tool_context),
            preflight=preflight,
        ).output
        verdicts = {v.test_ref: v for v in report.verdicts}

    final: list[FinalValidation] = []
    for test in data.test_cases:
        decision = decisions[test.ref]
        verdict = verdicts.get(test.ref)
        if not decision.allowed:
            status, decided_by = "rejected", "catalogue"
        elif verdict is None:  # cannot happen after the guardrail; fail closed anyway
            status, decided_by = "needs_human_review", "validator_agent"
        else:
            status = {"approve": "approved", "reject": "rejected"}.get(
                verdict.verdict, "needs_human_review"
            )
            decided_by = "validator_agent"
        final.append(
            FinalValidation(
                test_ref=test.ref,
                status=status,  # type: ignore[arg-type]
                decided_by=decided_by,  # type: ignore[arg-type]
                catalogue=decision,
                agent_verdict=verdict,
                catalogue_id=catalogue.id,
                catalogue_version=catalogue.version,
                catalogue_sha256=catalogue.sha256,
                content_sha256=content_sha256(test),
            )
        )
    return ValidationOutcome(decisions=final)
