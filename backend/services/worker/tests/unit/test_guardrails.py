from __future__ import annotations

from typing import Any

import pytest
from crewai.tasks.task_output import TaskOutput

from aisec_worker.contracts.endpoint_review import EndpointAnalysis, SecurityEvaluation
from aisec_worker.crews.endpoint_review.guardrails import (
    check_endpoint_analysis,
    check_security_evaluation,
    endpoint_analysis_guardrail,
    security_evaluation_guardrail,
)
from aisec_worker.crews.endpoint_review.service import load_endpoint

SPEC = load_endpoint()


def analysis(**overrides: Any) -> EndpointAnalysis:
    data: dict[str, Any] = {
        "method": "GET",
        "path": "/api/Users/{id}",
        "purpose": "Returns a user record.",
        "authentication_required": True,
        "authentication_scheme": "bearer",
        "parameters": [
            {
                "name": "id",
                "location": "path",
                "data_type": "integer",
                "semantic": "object_identifier",
                "user_controlled": True,
                "note": "Selects the user record.",
            }
        ],
        "sensitive_response_fields": [
            {"field": "password", "category": "credential", "reason": "Password hash exposed."}
        ],
        "observations": ["Returns the full user object."],
    }
    data.update(overrides)
    return EndpointAnalysis.model_validate(data)


def evaluation(**overrides: Any) -> SecurityEvaluation:
    data: dict[str, Any] = {
        "method": "GET",
        "path": "/api/Users/{id}",
        "overall_risk": "high",
        "risk_score": 8.0,
        "risks": [
            {
                "category": "API1:2023 Broken Object Level Authorization",
                "title": "IDOR on user id",
                "description": "Any user may read other users by changing id.",
                "evidence": "id is a user-controlled object identifier.",
                "likelihood": "high",
                "impact": "high",
            }
        ],
        "recommended_tests": ["Request another user's id with a low-privilege token."],
        "remediations": ["Enforce object-level authorization."],
        "analysis_review": {"completeness_score": 4, "gaps": []},
    }
    data.update(overrides)
    return SecurityEvaluation.model_validate(data)


def _task_output(model: Any) -> TaskOutput:
    return TaskOutput(description="t", agent="a", raw="{}", pydantic=model)


def test_valid_analysis_passes() -> None:
    assert check_endpoint_analysis(analysis(), SPEC) == []


@pytest.mark.parametrize(
    ("overrides", "fragment"),
    [
        ({"path": "/api/Products/{id}"}, "must describe exactly GET /api/Users/{id}"),
        ({"method": "POST"}, "must describe exactly"),
        ({"parameters": []}, "missing: id"),
        ({"authentication_required": False}, "authentication_required must be true"),
    ],
)
def test_analysis_errors(overrides: dict[str, Any], fragment: str) -> None:
    errors = check_endpoint_analysis(analysis(**overrides), SPEC)
    assert any(fragment in e for e in errors), errors


def test_invented_path_parameter_rejected() -> None:
    extra = {
        "name": "userId",
        "location": "path",
        "data_type": "integer",
        "semantic": "user_identifier",
        "user_controlled": True,
        "note": "invented",
    }
    a = analysis(parameters=[*analysis().model_dump()["parameters"], extra])
    assert any("do not exist" in e for e in check_endpoint_analysis(a, SPEC))


def test_path_parameter_must_be_user_controlled() -> None:
    """Regression: qwen2.5:14b claimed the path id was not client-controlled."""
    params = analysis().model_dump()["parameters"]
    params[0]["user_controlled"] = False
    errors = check_endpoint_analysis(analysis(parameters=params), SPEC)
    assert any("user_controlled must be true" in e for e in errors), errors


def test_valid_evaluation_passes() -> None:
    assert check_security_evaluation(evaluation(), SPEC) == []


@pytest.mark.parametrize(
    ("overrides", "fragment"),
    [
        ({"risk_score": 3.0}, "inconsistent with overall_risk 'high'"),
        ({"overall_risk": "critical", "risk_score": 9.5, "risks": []}, "no risks are listed"),
        ({"path": "/other"}, "must be about exactly"),
    ],
)
def test_evaluation_errors(overrides: dict[str, Any], fragment: str) -> None:
    errors = check_security_evaluation(evaluation(**overrides), SPEC)
    assert any(fragment in e for e in errors), errors


def test_duplicate_risks_rejected() -> None:
    risk = evaluation().model_dump()["risks"][0]
    errors = check_security_evaluation(evaluation(risks=[risk, risk]), SPEC)
    assert any("duplicate" in e for e in errors)


def test_guardrail_callables_follow_crewai_contract() -> None:
    ok, value = endpoint_analysis_guardrail(SPEC)(_task_output(analysis()))
    assert ok and isinstance(value, TaskOutput)

    ok, message = security_evaluation_guardrail(SPEC)(_task_output(evaluation(risk_score=1.0)))
    assert not ok and "Use these bands" in message

    ok, message = endpoint_analysis_guardrail(SPEC)(_task_output(None))
    assert not ok and "EndpointAnalysis schema" in message
