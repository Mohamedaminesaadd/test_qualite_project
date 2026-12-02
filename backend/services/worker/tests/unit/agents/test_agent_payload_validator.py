"""Agent 4: Payload Validator Agent."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from aisec_worker.agents.payload_validator import PAYLOAD_VALIDATOR, validate_test_plan
from aisec_worker.catalogue import content_sha256, load_catalogue
from aisec_worker.contracts.validation import PayloadValidationInput, ValidationReport
from aisec_worker.errors import CatalogueError, GuardrailRejectedError
from support.builders import AUTH_PROFILES, endpoint, make_test_case, shop_tests

BAD = make_test_case(
    "TC09",
    mutations=[
        {"location": "path", "name": "id", "value": "http://10.0.0.1/admin", "payload_ref": None}
    ],
)


def _input(catalogue, tests: list[Any]) -> PayloadValidationInput:
    return PayloadValidationInput(
        test_cases=tests,
        endpoints=[endpoint("E02"), endpoint("E04")],
        techniques=catalogue.views(),
        auth_profiles=AUTH_PROFILES,
    )


def _verdict(
    ref: str, verdict: str = "approve", reasons: list[str] | None = None
) -> dict[str, Any]:
    return {
        "test_ref": ref,
        "verdict": verdict,
        "reasons": reasons or (["approved_safe"] if verdict == "approve" else ["duplicate"]),
        "note": "Reviewed.",
    }


def _answer(*verdicts: dict[str, Any]) -> str:
    return json.dumps({"verdicts": list(verdicts)})


def test_definition_matches_specification() -> None:
    p = PAYLOAD_VALIDATOR.persona
    assert p["role"] == "Security Policy Reviewer"
    assert p["goal"].startswith(
        "Validate proposed test cases against an independently maintained safe testing catalogue"
    )
    assert PAYLOAD_VALIDATOR.profile.allowed_tools == frozenset(
        {"safe_test_catalog", "security_policy"}
    )  # read-only tools
    assert PAYLOAD_VALIDATOR.output_model is ValidationReport


def test_catalogue_rejections_never_reach_the_agent(make_runner, catalogue, llm) -> None:
    good = shop_tests()[0]
    runner = make_runner([_answer(_verdict("TC01"))])

    outcome = validate_test_plan(runner, catalogue, _input(catalogue, [good, BAD]))

    decisions = {d.test_ref: d for d in outcome.decisions}
    assert decisions["TC01"].status == "approved"
    assert decisions["TC01"].decided_by == "validator_agent"
    assert decisions["TC09"].status == "rejected"
    assert decisions["TC09"].decided_by == "catalogue"
    assert "CAT-URL-NOT-ALLOWED" in decisions["TC09"].catalogue.rule_ids
    assert decisions["TC09"].agent_verdict is None
    assert "TC09" not in llm.prompts[0]  # the agent never saw the rejected test
    assert outcome.approved_refs == ["TC01"]


def test_agent_cannot_readmit_a_catalogue_rejected_test(make_runner, catalogue, llm) -> None:
    good = shop_tests()[0]
    sneaky = _answer(_verdict("TC01"), _verdict("TC09"))  # tries to approve the rejected test
    runner = make_runner([sneaky, _answer(_verdict("TC01"))])

    outcome = validate_test_plan(runner, catalogue, _input(catalogue, [good, BAD]))

    assert "unknown tests ['TC09']" in llm.prompts[1]
    assert {d.test_ref: d.status for d in outcome.decisions} == {
        "TC01": "approved",
        "TC09": "rejected",
    }


def test_agent_rejections_and_escalations_are_final(make_runner, catalogue) -> None:
    tests = shop_tests()
    runner = make_runner(
        [
            _answer(
                _verdict("TC01"),
                _verdict("TC02", "reject", ["duplicate"]),
                _verdict("TC03", "needs_human_review", ["policy_concern"]),
            )
        ]
    )
    outcome = validate_test_plan(runner, catalogue, _input(catalogue, tests))
    assert {d.test_ref: d.status for d in outcome.decisions} == {
        "TC01": "approved",
        "TC02": "rejected",
        "TC03": "needs_human_review",
    }


def test_every_decision_pins_catalogue_and_test_content(make_runner, catalogue) -> None:
    good = shop_tests()[0]
    outcome = validate_test_plan(
        make_runner([_answer(_verdict("TC01"))]), catalogue, _input(catalogue, [good])
    )
    decision = outcome.decisions[0]
    assert decision.catalogue_sha256 == catalogue.sha256
    assert decision.catalogue_version == catalogue.version
    assert decision.content_sha256 == content_sha256(good)


def test_all_rejected_means_no_llm_call(make_runner, catalogue, llm) -> None:
    outcome = validate_test_plan(make_runner([]), catalogue, _input(catalogue, [BAD]))
    assert outcome.approved_refs == []
    assert llm.calls == []


def test_missing_verdicts_and_bad_reasons_exhaust_retries(make_runner, catalogue) -> None:
    tests = shop_tests()[:2]
    wrong = _answer(_verdict("TC01", "approve", ["duplicate"]))  # TC02 missing, bad reason
    runner = make_runner([wrong] * 3)
    with pytest.raises(GuardrailRejectedError, match="Missing verdicts"):
        validate_test_plan(runner, catalogue, _input(catalogue, tests))


def test_tampered_catalogue_is_refused(tmp_path) -> None:
    original = load_catalogue()
    copy = tmp_path / "catalogue.yaml"
    copy.write_text(
        Path(original.source)
        .read_text(encoding="utf-8")
        .replace("max_sleep_seconds: 5", "max_sleep_seconds: 30")
    )
    with pytest.raises(CatalogueError, match="does not match the pinned"):
        load_catalogue(copy, expected_sha256=original.sha256)
