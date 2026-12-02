"""Deterministic safe-testing-catalogue checks (the authority on what a test may do)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from aisec_worker.catalogue import load_catalogue
from aisec_worker.errors import CatalogueError
from support.builders import AUTH_PROFILES, endpoint, make_test_case


@pytest.fixture(scope="module")
def cat():
    return load_catalogue()


def _check(cat, endpoint_ref: str = "E02", profiles: list[str] | None = None, **kw: Any):
    test = make_test_case("TC01", endpoint_ref=endpoint_ref, **kw)
    return cat.check(test, endpoint(endpoint_ref), profiles or AUTH_PROFILES)


def _sqli(value: str | None = None, ref: str | None = None) -> dict[str, Any]:
    return dict(
        category="API8:2023 Security Misconfiguration",
        technique_id="api8.sqli_error_based",
        auth_profile="anonymous",
        mutations=[{"location": "query", "name": "q", "value": value, "payload_ref": ref}],
        detectors=["error_signature"],
    )


def test_catalogue_loads_with_identity_and_hash(cat) -> None:
    assert cat.id == "aisec-safe-testing-catalogue"
    assert len(cat.sha256) == 64
    assert all(not v.id.startswith("api") or "." in v.id for v in cat.views())


def test_valid_tests_are_allowed(cat) -> None:
    assert _check(cat).allowed
    assert _check(cat, "E04", **_sqli(ref="single_quote")).allowed


@pytest.mark.parametrize(
    "value",
    [
        "http://evil.example/x",
        "//evil.example/a",
        "10.0.0.1",
        "localhost:8080",
        "[::1]",
        "gopher://x",
    ],
)
def test_urls_hosts_and_ips_are_denied(cat, value: str) -> None:
    decision = _check(cat, "E04", **_sqli(value=value))
    assert not decision.allowed and "CAT-URL-NOT-ALLOWED" in decision.rule_ids


def test_canary_placeholder_is_the_only_url(cat) -> None:
    ssrf = dict(
        endpoint_ref="E04",
        category="API7:2023 Server Side Request Forgery",
        technique_id="api7.url_parameter_canary",
        auth_profile="anonymous",
        mutations=[{"location": "query", "name": "q", "value": None, "payload_ref": "canary_url"}],
        detectors=["canary_hit"],
    )
    assert cat.check(make_test_case("TC01", **ssrf), endpoint("E04"), AUTH_PROFILES).allowed


@pytest.mark.parametrize(
    ("value", "rule"),
    [
        ("'; DROP TABLE Users;--", "PAYLOAD-SQL-DDL"),
        ("' ; DELETE FROM users", "PAYLOAD-SQL-DML-WRITE"),
        ("x; rm -rf /", "PAYLOAD-SHELL-DESTRUCTIVE"),
        ("$(curl evil)", "PAYLOAD-SHELL-NETWORK"),
        ('{"$where": "sleep(100)"}', "PAYLOAD-NOSQL-JS"),
        ("1' AND SLEEP(30)--", "CAT-TIME-BOUND"),
        ("{{SECRET_KEY}}", "CAT-PLACEHOLDER-UNKNOWN"),
        ("{{CANARY_URL", "CAT-PLACEHOLDER-MALFORMED"),
        ("\U0001f600" * 600, "CAT-VALUE-TOO-LONG"),  # 600 chars fit the schema; 2400 bytes do not
    ],
)
def test_dangerous_payloads_are_denied(cat, value: str, rule: str) -> None:
    decision = _check(cat, "E04", **_sqli(value=value))
    assert rule in decision.rule_ids


def test_bounded_sleep_is_allowed(cat) -> None:
    assert _check(cat, "E04", **_sqli(value="1' AND SLEEP(3)--")).allowed


@pytest.mark.parametrize(
    ("kw", "rule"),
    [
        ({"technique_id": "api1.does_not_exist"}, "CAT-TECH-UNKNOWN"),
        ({"category": "API8:2023 Security Misconfiguration"}, "CAT-CATEGORY-MISMATCH"),
        ({"detectors": ["timing"]}, "CAT-DETECTOR-NOT-ALLOWED"),
        ({"auth_profile": "root"}, "CAT-PROFILE-UNKNOWN"),
        (
            {
                "mutations": [
                    {
                        "location": "path",
                        "name": "id",
                        "value": "{{OBJECT_ID_OF:user_a}}",
                        "payload_ref": None,
                    }
                ]
            },
            "CAT-PLACEHOLDER-PROFILE",
        ),
        (
            {
                "mutations": [
                    {"location": "path", "name": "userId", "value": "1", "payload_ref": None}
                ]
            },
            "CAT-PARAM-UNKNOWN",
        ),
        (
            {
                "mutations": [
                    {"location": "header", "name": "Host", "value": "x", "payload_ref": None}
                ]
            },
            "CAT-HEADER-NOT-ALLOWED",
        ),
        (
            {
                "mutations": [
                    {"location": "path", "name": "id", "value": "1", "payload_ref": "id_one"}
                ]
            },
            "CAT-MUTATION-SHAPE",
        ),
        (
            {
                "mutations": [
                    {"location": "path", "name": "id", "value": None, "payload_ref": "nope"}
                ]
            },
            "CAT-PAYLOAD-UNKNOWN",
        ),
        ({"mutations": []}, "CAT-PLACEHOLDER-REQUIRED"),
    ],
)
def test_structural_rules(cat, kw: dict[str, Any], rule: str) -> None:
    assert rule in _check(cat, **kw).rule_ids


def test_two_user_profiles_required_for_cross_user_tests(cat) -> None:
    assert "CAT-REQUIRES-TWO-USERS" in _check(cat, profiles=["anonymous", "user_a"]).rule_ids


def test_method_must_be_allowed_by_technique(cat) -> None:
    decision = cat.check(make_test_case("TC01", endpoint_ref="E01"), endpoint("E01"), AUTH_PROFILES)
    assert "CAT-METHOD-NOT-ALLOWED" in decision.rule_ids  # cross-user access is GET-only


def test_forbidden_headers_even_when_headers_allowed(cat) -> None:
    kw = dict(
        category="API2:2023 Broken Authentication",
        technique_id="api2.invalid_token",
        auth_profile="anonymous",
        mutations=[
            {"location": "header", "name": "Host", "value": "internal", "payload_ref": None}
        ],
        detectors=["auth_bypass"],
    )
    assert "CAT-HEADER-FORBIDDEN" in _check(cat, **kw).rule_ids


def test_new_body_fields_only_for_mass_assignment(cat) -> None:
    ep = endpoint("E05")
    base = dict(
        endpoint_ref="E05",
        category="API3:2023 Broken Object Property Level Authorization",
        detectors=["field_acceptance"],
        auth_profile="user_a",
    )
    mass = make_test_case(
        "TC01",
        technique_id="api3.mass_assignment_privileged_field",
        mutations=[
            {"location": "body", "name": "role", "value": None, "payload_ref": "role_admin"}
        ],
        **base,
    )
    assert cat.check(mass, ep, AUTH_PROFILES).allowed
    probe = make_test_case(
        "TC02",
        technique_id="api8.verbose_error_probe",
        mutations=[
            {"location": "body", "name": "role", "value": None, "payload_ref": "type_confusion"}
        ],
        **{
            **base,
            "category": "API8:2023 Security Misconfiguration",
            "detectors": ["error_signature"],
        },
    )
    assert "CAT-FIELD-UNKNOWN" in cat.check(probe, ep, AUTH_PROFILES).rule_ids


def test_unknown_endpoint_is_denied(cat) -> None:
    assert "CAT-ENDPOINT-UNKNOWN" in cat.check(make_test_case("TC01"), None, AUTH_PROFILES).rule_ids


def test_missing_invalid_or_tampered_catalogues_fail_closed(tmp_path: Path) -> None:
    with pytest.raises(CatalogueError, match="not found"):
        load_catalogue(tmp_path / "missing.yaml")
    bad = tmp_path / "bad.yaml"
    bad.write_text("catalogue: {id: x}\n")
    with pytest.raises(CatalogueError, match="invalid"):
        load_catalogue(bad)
    good = load_catalogue()
    with pytest.raises(CatalogueError, match="does not match"):
        load_catalogue(Path(good.source), expected_sha256="0" * 64)
