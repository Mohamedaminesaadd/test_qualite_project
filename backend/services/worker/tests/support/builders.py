"""Deterministic sample data shared by unit and live tests."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from aisec_worker.agents.tools.context import ToolContext
from aisec_worker.contracts.analysis import EndpointRisk
from aisec_worker.contracts.common import OwaspApiCategory
from aisec_worker.contracts.findings import (
    ExecutionEvidence,
    Finding,
    ResultAnalysisInput,
    Signal,
    VerifiedFinding,
)
from aisec_worker.contracts.recon import (
    APIInventory,
    InventoryEndpoint,
    InventoryField,
    InventoryParameter,
    OpenAPIDigest,
)
from aisec_worker.contracts.scope import LabScope, LabTarget, TargetAuthorization
from aisec_worker.contracts.test_plan import Mutation, TestCaseSpec
from aisec_worker.openapi import parse_openapi
from aisec_worker.policy.authorization import StaticAuthorizationSource
from aisec_worker.zap.source import StaticZapResultsSource

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
SPEC_PATH = FIXTURES / "shop-openapi.yaml"
AUTH_PROFILES = ["anonymous", "user_a", "user_b"]

_SENSITIVITY = {
    "password": "credential",
    "email": "personal_data",
    "umail": "personal_data",
    "role": "authorization",
    "token": "security_token",
    "lastloginip": "internal_infrastructure",
    "price": "financial",
}


def shop_digest() -> OpenAPIDigest:
    return parse_openapi(SPEC_PATH.read_bytes())


def _semantic(name: str) -> str:
    lowered = name.lower()
    if lowered == "id" or lowered.endswith("id"):
        return "object_identifier"
    if lowered in ("q", "search", "query"):
        return "search_query"
    return "other"


def _sensitivity(name: str) -> str:
    return _SENSITIVITY.get(name.rsplit(".", 1)[-1].removesuffix("[]").lower(), "none")


def inventory_from_digest(digest: OpenAPIDigest) -> APIInventory:
    """A correct inventory for ``digest`` (what a well-behaved Recon agent returns)."""
    endpoints = []
    for op in digest.operations:
        endpoints.append(
            InventoryEndpoint(
                ref=op.ref,
                method=op.method,
                path=op.path,
                summary=f"{op.method} {op.path}",
                auth_required=bool(op.security),
                auth_schemes=list(op.security),
                parameters=[
                    InventoryParameter(
                        name=p.name,
                        location=p.location,
                        data_type=p.schema_type,
                        required=p.required,
                        semantic=_semantic(p.name),  # type: ignore[arg-type]
                        user_controlled=p.location in ("path", "query", "body"),
                    )
                    for p in op.parameters
                ],
                request_fields=[
                    InventoryField(
                        name=f.name, data_type=f.schema_type, sensitivity=_sensitivity(f.name)
                    )  # type: ignore[arg-type]
                    for f in op.request_fields
                ],
                response_fields=[
                    InventoryField(
                        name=f.name, data_type=f.schema_type, sensitivity=_sensitivity(f.name)
                    )  # type: ignore[arg-type]
                    for f in op.response_fields
                ],
            )
        )
    return APIInventory(endpoints=endpoints, observations=["Bearer JWT protects most operations."])


def shop_endpoints() -> list[InventoryEndpoint]:
    return inventory_from_digest(shop_digest()).endpoints


def endpoint(ref: str) -> InventoryEndpoint:
    return next(e for e in shop_endpoints() if e.ref == ref)


def risk(ref: str, category: OwaspApiCategory, **kw: Any) -> EndpointRisk:
    data: dict[str, Any] = {
        "endpoint_ref": ref,
        "category": category,
        "title": f"{category.code} on {ref}",
        "likelihood": "high",
        "impact": "high",
        "priority": "P1",
        "rationale": "Object identifier in the path selects another user's record.",
        "evidence": "Path parameter 'id' is an object identifier.",
    }
    data.update(kw)
    return EndpointRisk.model_validate(data)


def shop_risks() -> list[EndpointRisk]:
    return [
        risk("E02", OwaspApiCategory.API1),
        risk("E02", OwaspApiCategory.API3, rationale="Response contains password hash."),
        risk("E04", OwaspApiCategory.API8, likelihood="medium", priority="P2"),
    ]


def make_test_case(ref: str, **kw: Any) -> TestCaseSpec:
    data: dict[str, Any] = {
        "ref": ref,
        "endpoint_ref": "E02",
        "category": OwaspApiCategory.API1,
        "technique_id": "api1.cross_user_object_access",
        "auth_profile": "user_a",
        "mutations": [
            {
                "location": "path",
                "name": "id",
                "value": "{{OBJECT_ID_OF:user_b}}",
                "payload_ref": None,
            }
        ],
        "expected_secure_behavior": "403 or 404 for another user's record.",
        "detectors": ["cross_user_access", "status_differential"],
        "priority": "P1",
        "rationale": "Checks object-level authorization on the user id.",
    }
    data.update(kw)
    if "mutations" in kw:
        data["mutations"] = [
            m if isinstance(m, Mutation) else Mutation.model_validate(m) for m in kw["mutations"]
        ]
    return TestCaseSpec.model_validate(data)


def shop_tests() -> list[TestCaseSpec]:
    return [
        make_test_case("TC01"),
        make_test_case(
            "TC02",
            category=OwaspApiCategory.API3,
            technique_id="api3.excessive_data_exposure_review",
            mutations=[],
            detectors=["data_exposure"],
            expected_secure_behavior="No password hash or internal IP in the response.",
        ),
        make_test_case(
            "TC03",
            endpoint_ref="E04",
            category=OwaspApiCategory.API8,
            technique_id="api8.sqli_error_based",
            auth_profile="anonymous",
            mutations=[
                {"location": "query", "name": "q", "value": None, "payload_ref": "single_quote"}
            ],
            detectors=["error_signature"],
            priority="P2",
            expected_secure_behavior="Input is handled without database errors.",
        ),
    ]


def analysis_input() -> ResultAnalysisInput:
    tests = shop_tests()[:2]
    return ResultAnalysisInput(
        endpoint=endpoint("E02"),
        test_cases=tests,
        evidence=[
            ExecutionEvidence(
                ref="X01",
                test_ref=None,
                kind="baseline",
                status_code=200,
                latency_ms=40,
                response_excerpt='{"id":2,"email":"user_a@lab"}',
            ),
            ExecutionEvidence(
                ref="X02",
                test_ref="TC01",
                kind="test",
                status_code=200,
                latency_ms=45,
                response_excerpt='{"id":3,"email":"user_b@lab","password":"<redacted>"}',
                signals=[
                    Signal(
                        detector="cross_user_access",
                        strength="strong",
                        detail="Response identity matches user_b while authenticated as user_a.",
                    )
                ],
            ),
            ExecutionEvidence(
                ref="X03",
                test_ref="TC02",
                kind="test",
                status_code=200,
                latency_ms=41,
                response_excerpt='{"id":2,"email":"user_a@lab","password":"<redacted>"}',
                signals=[
                    Signal(
                        detector="data_exposure",
                        strength="weak",
                        detail="Key 'password' present in response.",
                    )
                ],
            ),
        ],
    )


def finding(ref: str, **kw: Any) -> Finding:
    data: dict[str, Any] = {
        "ref": ref,
        "endpoint_ref": "E02",
        "test_refs": ["TC01"],
        "category": OwaspApiCategory.API1,
        "title": "Users can read other users' accounts",
        "classification": "confirmed",
        "severity": "high",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N",  # scores 7.1 (high)
        "evidence_refs": ["X02", "X01"],
        "reasoning": "With user_a's token the API returned user_b's record (strong signal).",
        "remediation": "Enforce object ownership checks on /api/Users/{id}.",
    }
    data.update(kw)
    return Finding.model_validate(data)


def findings_json(*items: Finding) -> str:
    return json.dumps({"findings": [f.model_dump(mode="json") for f in items]})


def verified(*items: tuple[Finding, float | None, str]) -> list[VerifiedFinding]:
    return [
        VerifiedFinding(
            finding=f, method="GET", path="/api/Users/{id}", cvss_score=score, strongest_signal=sig
        )  # type: ignore[arg-type]
        for f, score, sig in items
    ]


def shop_verified_findings() -> list[VerifiedFinding]:
    return verified(
        (finding("F01"), 7.1, "strong"),
        (
            finding(
                "F02",
                test_refs=["TC02"],
                category=OwaspApiCategory.API3,
                title="Password hash returned in <script>alert(1)</script> user record",
                classification="potential",
                severity="medium",
                cvss_vector=None,
                evidence_refs=["X03"],
                reasoning="The response contains a 'password' key; only a weak signal.",
                remediation="Remove credential fields from responses.",
            ),
            None,
            "weak",
        ),
        (
            finding(
                "F03",
                test_refs=["TC02"],
                category=OwaspApiCategory.API8,
                title="No SQL errors observed",
                classification="false_positive",
                severity="low",
                cvss_vector=None,
                evidence_refs=["X03"],
                reasoning="No error signature.",
                remediation="None required.",
            ),
            None,
            "none",
        ),
    )


# --------------------------------------------------------------------------------------------
# Lab scope and tool context
# --------------------------------------------------------------------------------------------

ZAP_ALERTS_PATH = FIXTURES / "zap-alerts.json"
TARGET_ID = "lab-shop"


def lab_scope(
    *,
    status: str = "approved",
    hours_left: float = 24,
    categories: list[str] | None = None,
    scan_id: str = "scan-001",
) -> LabScope:
    now = datetime.now(UTC)
    return LabScope(
        scan_id=scan_id,
        target=LabTarget(target_id=TARGET_ID, name="Lab Shop (Juice Shop)", hosts=("juice-shop",)),
        authorization=TargetAuthorization(
            authorization_id="auth-001",
            target_id=TARGET_ID,
            status=status,  # type: ignore[arg-type]
            valid_from=now - timedelta(hours=48),
            valid_until=now + timedelta(hours=hours_left),
            allowed_categories=categories or [c.code.split(":")[0] for c in OwaspApiCategory],
            approved_by="approver@lab",
        ),
        auth_profiles=tuple(AUTH_PROFILES),
    )


def make_tool_context(**overrides: Any) -> ToolContext:
    from aisec_worker.catalogue import load_catalogue

    scope = overrides.pop("scope", None) or lab_scope()
    defaults: dict[str, Any] = {
        "catalogue": load_catalogue(),
        "specs": {"shop": SPEC_PATH.read_bytes()},
        "inventory": shop_endpoints(),
        "evidence": analysis_input().evidence,
        "zap_source": StaticZapResultsSource(json.loads(ZAP_ALERTS_PATH.read_text())),
    }
    defaults.update(overrides)
    authorizations = defaults.pop("authorizations", None) or StaticAuthorizationSource(
        scope.authorization
    )
    return ToolContext(scope=scope, authorizations=authorizations, **defaults)
