"""SecurityPolicyTool and the deterministic SecurityPolicy."""

from __future__ import annotations

from typing import Any

import pytest

from aisec_worker.agents.tools.security_policy import SecurityPolicyTool
from aisec_worker.catalogue import load_catalogue
from aisec_worker.policy import SecurityPolicy, StaticAuthorizationSource
from support.builders import TARGET_ID, lab_scope, make_test_case, make_tool_context, shop_endpoints


def _args(**kw: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "target_id": TARGET_ID,
        "endpoint_ref": "E02",
        "category": "API1",
        "technique_id": "api1.cross_user_object_access",
        "auth_profile": "user_a",
        "mutations": [{"location": "path", "name": "id", "value": "{{OBJECT_ID_OF:user_b}}"}],
        "detectors": ["cross_user_access"],
    }
    data.update(kw)
    return data


@pytest.fixture
def tool(tool_context) -> SecurityPolicyTool:
    return SecurityPolicyTool(owner_key="payload_validator").bind(tool_context)


def _rules(out) -> set[str]:  # type: ignore[no-untyped-def]
    return {v.rule_id for v in out.data.violations}


def test_allowed_test(tool) -> None:
    out = tool.invoke(_args())
    assert out.ok and out.data.allowed and out.data.violations == []
    assert out.data.authorization_id == "auth-001"


@pytest.mark.parametrize(
    ("kw", "rule"),
    [
        ({"target_id": "production-api"}, "POLICY-TARGET-NOT-AUTHORIZED"),
        ({"endpoint_ref": "E77"}, "POLICY-ENDPOINT-OUT-OF-SCOPE"),
        (
            {"mutations": [{"location": "path", "name": "id", "value": "http://169.254.169.254/"}]},
            "CAT-URL-NOT-ALLOWED",
        ),
        (
            {
                "endpoint_ref": "E04",
                "category": "API8",
                "technique_id": "api8.sqli_error_based",
                "auth_profile": "anonymous",
                "mutations": [
                    {"location": "query", "name": "q", "value": "'; DROP TABLE Users;--"}
                ],
                "detectors": ["error_signature"],
            },
            "PAYLOAD-SQL-DDL",
        ),
        (
            {"mutations": [{"location": "path", "name": "id", "value": "1"}] * 6},
            "CAT-MUTATION-COUNT",
        ),
        ({"technique_id": "api1.adjacent_id_probe", "category": "API3"}, "CAT-CATEGORY-MISMATCH"),
    ],
)
def test_prohibited_tests_are_rejected_with_rule_ids(tool, kw, rule) -> None:
    out = tool.invoke(_args(**kw))
    assert out.ok and not out.data.allowed
    assert rule in _rules(out)


def test_category_must_be_covered_by_the_authorization() -> None:
    ctx = make_tool_context(scope=lab_scope(categories=["API8"]))
    out = SecurityPolicyTool(owner_key="payload_validator").bind(ctx).invoke(_args())
    assert "POLICY-CATEGORY-NOT-AUTHORIZED" in _rules(out)


@pytest.mark.parametrize(
    ("kw", "code"),
    [
        ({"category": "API42"}, "invalid_input"),
        ({"target_id": "http://juice-shop:3000"}, "invalid_input"),
        ({"endpoint_ref": "/rest/admin"}, "invalid_input"),
        ({"technique_id": "custom.exploit"}, "invalid_input"),
        ({"unexpected": True}, "invalid_input"),
    ],
)
def test_invalid_inputs(tool, kw, code) -> None:
    out = tool.invoke(_args(**kw))
    assert not out.ok and out.error.code == code


def test_revoked_authorization_refuses_the_call(tool_context, tool) -> None:
    source = tool_context.authorizations
    revoked = tool_context.scope.authorization.model_copy(update={"status": "revoked"})
    source.replace(revoked)
    out = tool.invoke(_args())
    assert not out.ok and out.error.code == "authorization_inactive"


def test_policy_reports_inactive_authorization_directly() -> None:
    scope = lab_scope()
    source = StaticAuthorizationSource(scope.authorization.model_copy(update={"status": "expired"}))
    policy = SecurityPolicy(
        scope, catalogue=load_catalogue(), inventory=shop_endpoints(), authorizations=source
    )
    decision = policy.check(target_id=TARGET_ID, test=make_test_case("TC01"))
    assert not decision.allowed
    assert "POLICY-AUTHORIZATION-INACTIVE" in {v.rule_id for v in decision.violations}
