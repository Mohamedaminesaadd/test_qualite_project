"""Agent 3: Test Scenario Generator Agent."""

from __future__ import annotations

import json
from typing import Any

import pytest

from aisec_worker.agents.test_designer import TEST_DESIGNER, design_tests
from aisec_worker.contracts.test_plan import TestDesignInput, TestPlan
from aisec_worker.errors import AgentInputError, GuardrailRejectedError
from support.builders import AUTH_PROFILES, endpoint, make_test_case, shop_risks, shop_tests


def _input(catalogue, **kw: Any) -> TestDesignInput:
    data: dict[str, Any] = {
        "endpoints": [endpoint("E02"), endpoint("E04")],
        "risks": shop_risks(),
        "techniques": catalogue.views(),
        "auth_profiles": AUTH_PROFILES,
        "max_tests_per_endpoint": 3,
    }
    data.update(kw)
    return TestDesignInput.model_validate(data)


def _answer(*tests: Any) -> str:
    return json.dumps({"test_cases": [t.model_dump(mode="json") for t in tests]})


def test_definition_matches_specification() -> None:
    p = TEST_DESIGNER.persona
    assert p["role"] == "Security Test Designer"
    assert p["goal"].startswith("Generate structured, non-destructive security testing scenarios")
    assert TEST_DESIGNER.profile.allowed_tools == frozenset(
        {"safe_test_catalog", "security_policy"}
    )  # read-only tools


def test_returns_catalogue_compliant_plan(make_runner, catalogue, llm) -> None:
    runner = make_runner([_answer(*shop_tests())])
    plan = design_tests(runner, catalogue, _input(catalogue))
    assert isinstance(plan, TestPlan)
    assert [t.ref for t in plan.test_cases] == ["TC01", "TC02", "TC03"]
    prompt = llm.prompts[0]
    assert "{{CANARY_URL}}" in prompt  # placeholder rules arrive via a trusted variable
    assert "api1.cross_user_object_access" in prompt  # catalogue techniques are offered


def test_url_in_payload_is_caught_by_catalogue_and_corrected(make_runner, catalogue, llm) -> None:
    ssrf = make_test_case(
        "TC01",
        mutations=[
            {
                "location": "path",
                "name": "id",
                "value": "http://169.254.169.254/",
                "payload_ref": None,
            }
        ],
    )
    runner = make_runner([_answer(ssrf), _answer(make_test_case("TC01"))])
    design_tests(runner, catalogue, _input(catalogue))
    assert "URLs, hosts and IPs are not allowed" in llm.prompts[1]


def test_technique_not_offered_is_rejected(make_runner, catalogue) -> None:
    rogue = make_test_case("TC01", technique_id="api1.mass_delete_all_users")
    runner = make_runner([_answer(rogue)] * 3)
    with pytest.raises(GuardrailRejectedError, match="not in the allowed list"):
        design_tests(runner, catalogue, _input(catalogue))


def test_tests_must_address_a_raised_risk(make_runner, catalogue, llm) -> None:
    off_topic = make_test_case(
        "TC01",
        endpoint_ref="E04",
        category="API1:2023 Broken Object Level Authorization",
        technique_id="api1.adjacent_id_probe",
        mutations=[],
        detectors=["status_differential"],
    )
    runner = make_runner([_answer(off_topic), _answer(make_test_case("TC01"))])
    design_tests(runner, catalogue, _input(catalogue))
    assert "no API1:2023 risk was raised for E04" in llm.prompts[1]


def test_per_endpoint_cap_is_enforced(make_runner, catalogue, llm) -> None:
    many = [make_test_case(f"TC0{i}") for i in range(1, 4)]
    runner = make_runner([_answer(*many), _answer(many[0])])
    design_tests(runner, catalogue, _input(catalogue, max_tests_per_endpoint=2))
    assert "E02 has 3 tests; the maximum is 2" in llm.prompts[1]


def test_destructive_literal_payload_is_rejected(make_runner, catalogue, llm) -> None:
    drop = make_test_case(
        "TC03",
        endpoint_ref="E04",
        category="API8:2023 Security Misconfiguration",
        technique_id="api8.sqli_error_based",
        auth_profile="anonymous",
        mutations=[
            {
                "location": "query",
                "name": "q",
                "value": "'; DROP TABLE Users;--",
                "payload_ref": None,
            }
        ],
        detectors=["error_signature"],
    )
    runner = make_runner([_answer(drop), _answer(shop_tests()[2])])
    design_tests(runner, catalogue, _input(catalogue))
    assert "Schema-destroying SQL" in llm.prompts[1]


def test_input_without_techniques_is_invalid(make_runner, catalogue) -> None:
    with pytest.raises(AgentInputError):
        make_runner([]).run(TEST_DESIGNER, _input(catalogue).model_dump() | {"techniques": []})


def test_valid_combinations_are_computed_per_endpoint_method(catalogue) -> None:
    # Regression (real scan): the model applied GET-only techniques to a PATCH endpoint and
    # failed the guardrail on every retry. Code now lists the valid combinations.
    from aisec_worker.agents.test_designer import applicable_techniques

    data = _input(catalogue)
    rows = applicable_techniques(data)
    methods = {e.ref: e.method for e in data.endpoints}
    by_id = {t.id: t for t in data.techniques}
    assert rows and {r["endpoint_ref"] for r in rows} <= set(methods)
    for row in rows:
        assert row["method"] == methods[row["endpoint_ref"]]
        for tid in row["technique_ids"]:
            assert by_id[tid].category.value == row["category"]
            assert row["method"] in by_id[tid].methods
    every = {
        (r["endpoint_ref"], r["category"], t.id)
        for r in rows
        for t in data.techniques
        if t.category.value == r["category"] and r["method"] in t.methods
    }
    listed = {(r["endpoint_ref"], r["category"], t) for r in rows for t in r["technique_ids"]}
    assert every == listed


def test_valid_combinations_reach_the_prompt(make_runner, catalogue, llm) -> None:
    runner = make_runner([_answer(*shop_tests())])
    design_tests(runner, catalogue, _input(catalogue))
    assert '"technique_ids":' in llm.prompts[0]
    assert "If technique_ids is empty, design no" in llm.prompts[0]
