"""EndpointAnalysisTool and the characterisation rules behind it."""

from __future__ import annotations

from typing import Any

import pytest

from aisec_worker.agents.tools.endpoint_analysis import EndpointAnalysisTool
from aisec_worker.analysis.endpoint import characterize
from aisec_worker.contracts.recon import InventoryEndpoint
from support.builders import endpoint


@pytest.fixture
def tool(tool_context) -> EndpointAnalysisTool:
    return EndpointAnalysisTool(owner_key="security_analyst").bind(tool_context)


def _hints(chars) -> dict[str, str]:  # type: ignore[no-untyped-def]
    return {h.category.code: h.strength for h in chars.candidate_categories}


def _custom(**kw: Any) -> InventoryEndpoint:
    base = endpoint("E02").model_dump()
    base.update(kw)
    return InventoryEndpoint.model_validate(base)


def test_user_record_endpoint(tool) -> None:
    out = tool.invoke({"endpoint_ref": "E02"})
    assert out.ok
    chars = out.data
    assert chars.object_identifier_params == ["id"]
    assert "user_management" in chars.sensitive_operations
    assert set(chars.sensitive_response_fields) >= {"password", "email", "role"}
    hints = _hints(chars)
    assert hints["API1:2023"] == "high"  # object id in the path of an authenticated endpoint
    assert hints["API3:2023"] == "high"  # several sensitive response fields
    assert chars.state_changing is False


def test_login_endpoint_is_an_authentication_operation(tool) -> None:
    chars = tool.invoke({"endpoint_ref": "E01"}).data
    assert chars.state_changing and "authentication" in chars.sensitive_operations
    assert _hints(chars)["API2:2023"] == "high"


def test_public_search_endpoint(tool) -> None:
    chars = tool.invoke({"endpoint_ref": "E04"}).data
    assert chars.free_text_inputs == ["q"]
    hints = _hints(chars)
    assert hints["API8:2023"] == "medium" and "API4:2023" in hints


@pytest.mark.parametrize(
    ("overrides", "category", "strength", "operation"),
    [
        (
            {
                "path": "/api/fetch",
                "parameters": [
                    {
                        "name": "url",
                        "location": "query",
                        "data_type": "string",
                        "required": True,
                        "semantic": "url",
                        "user_controlled": True,
                    }
                ],
            },
            "API7:2023",
            "high",
            None,
        ),
        (
            {
                "method": "POST",
                "path": "/api/Users",
                "parameters": [],
                "request_fields": [
                    {"name": "role", "data_type": "string", "sensitivity": "authorization"}
                ],
            },
            "API3:2023",
            "high",
            "user_management",
        ),
        ({"path": "/admin/config", "parameters": []}, "API5:2023", "high", "administration"),
        ({"path": "/api/v1/Users/{id}"}, "API9:2023", "medium", "legacy_version"),
        ({"method": "DELETE"}, "API1:2023", "high", "deletion"),
        (
            {"path": "/rest/basket/{id}/checkout", "method": "POST"},
            "API6:2023",
            "medium",
            "payment",
        ),
    ],
)
def test_rules(overrides, category, strength, operation) -> None:
    chars = characterize(_custom(**overrides))
    assert _hints(chars).get(category) == strength
    if operation:
        assert operation in chars.sensitive_operations


def test_sensitive_operation_without_auth_flags_api2() -> None:
    chars = characterize(_custom(path="/admin/users", auth_required=False, auth_schemes=[]))
    hint = next(h for h in chars.candidate_categories if h.category.code == "API2:2023")
    assert hint.strength == "high" and any("without authentication" in r for r in hint.reasons)


def test_every_hint_explains_itself(tool) -> None:
    for ref in ("E01", "E02", "E03", "E04", "E05"):
        for hint in tool.invoke({"endpoint_ref": ref}).data.candidate_categories:
            assert hint.reasons


@pytest.mark.parametrize(
    ("args", "code"),
    [
        ({"endpoint_ref": "E42"}, "out_of_scope"),
        ({"endpoint_ref": "/api/Users/1"}, "invalid_input"),
        ({}, "invalid_input"),
    ],
)
def test_invalid_requests(tool, args, code) -> None:
    out = tool.invoke(args)
    assert not out.ok and out.error.code == code
