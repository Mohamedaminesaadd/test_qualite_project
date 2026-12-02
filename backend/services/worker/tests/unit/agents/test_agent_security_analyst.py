"""Agent 2: Security Analyst Agent."""

from __future__ import annotations

import json
from typing import Any

import pytest

from aisec_worker.agents.security_analyst import SECURITY_ANALYST
from aisec_worker.contracts.analysis import RiskAssessment, SecurityAnalysisInput
from aisec_worker.contracts.common import OwaspApiCategory
from aisec_worker.errors import AgentInputError, GuardrailRejectedError
from support.builders import endpoint


def _input(**kw: Any) -> SecurityAnalysisInput:
    return SecurityAnalysisInput(endpoints=[endpoint("E02"), endpoint("E04")], **kw)


def _risk(ref: str, category: str, **kw: Any) -> dict[str, Any]:
    data = {
        "endpoint_ref": ref,
        "category": category,
        "title": "Risk",
        "likelihood": "high",
        "impact": "high",
        "priority": "P1",
        "rationale": "The id path parameter selects a stored user record.",
        "evidence": "Parameter id (path, object_identifier).",
    }
    data.update(kw)
    return data


def _answer(*risks: dict[str, Any]) -> str:
    return json.dumps({"risks": list(risks), "summary": "Small authenticated user API."})


API1 = OwaspApiCategory.API1.value
API3 = OwaspApiCategory.API3.value
API8 = OwaspApiCategory.API8.value


def test_definition_matches_specification() -> None:
    p = SECURITY_ANALYST.persona
    assert p["role"] == "API Security Specialist"
    assert p["goal"].startswith(
        "Identify potential security weaknesses using OWASP API Security Top 10 categories"
    )
    assert SECURITY_ANALYST.profile.allowed_tools == frozenset(
        {"endpoint_analysis"}
    )  # read-only tools


def test_returns_risk_assessment(make_runner, llm) -> None:
    runner = make_runner([_answer(_risk("E02", API1), _risk("E02", API3), _risk("E04", API8))])
    out = runner.run(SECURITY_ANALYST, _input()).output
    assert isinstance(out, RiskAssessment)
    assert {(r.endpoint_ref, r.category.code) for r in out.risks} == {
        ("E02", "API1:2023"),
        ("E02", "API3:2023"),
        ("E04", "API8:2023"),
    }
    # The prompt carries 2023 scope hints, so 2019-era names land in the right category.
    assert "excessive data exposure" in llm.prompts[0]


def test_unknown_endpoint_is_rejected_then_corrected(make_runner, llm) -> None:
    runner = make_runner([_answer(_risk("E09", API1)), _answer(_risk("E02", API1))])
    out = runner.run(SECURITY_ANALYST, _input()).output
    assert out.risks[0].endpoint_ref == "E02"
    assert "endpoint_ref E09 does not exist" in llm.prompts[1]


def test_category_outside_allowed_set_is_rejected(make_runner) -> None:
    runner = make_runner([_answer(_risk("E02", API8))] * 3)
    with pytest.raises(GuardrailRejectedError, match="not allowed"):
        runner.run(SECURITY_ANALYST, _input(allowed_categories=[OwaspApiCategory.API1]))


def test_duplicate_category_and_inconsistent_priority_get_feedback(make_runner, llm) -> None:
    bad = _answer(
        _risk("E02", API1),
        _risk("E02", API1, title="again"),
        _risk("E04", API8, impact="critical", priority="P3"),
    )
    good = _answer(_risk("E02", API1), _risk("E04", API8, impact="critical", priority="P1"))
    runner = make_runner([bad, good])
    runner.run(SECURITY_ANALYST, _input())
    assert "lists API1:2023 twice" in llm.prompts[1]
    assert "high x critical must be P1" in llm.prompts[1]


def test_empty_endpoint_list_is_invalid_input(make_runner) -> None:
    with pytest.raises(AgentInputError):
        make_runner([]).run(SECURITY_ANALYST, {"endpoints": []})
