"""EvidenceAnalysisTool, the detectors and the redaction behind it."""

from __future__ import annotations

from typing import Any

import pytest

from aisec_worker.agents.tools.evidence_analysis import EvidenceAnalysisTool
from aisec_worker.contracts.findings import ExecutionEvidence
from aisec_worker.detectors.redaction import redact
from support.builders import make_tool_context

JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIiwicm9sZSI6ImFkbWluIn0.c2lnbmF0dXJlLXZhbHVl"


def _ev(ref: str, kind: str = "test", **kw: Any) -> ExecutionEvidence:
    return ExecutionEvidence(
        ref=ref, test_ref=None if kind == "baseline" else "TC01", kind=kind, **kw
    )


EVIDENCE = [
    _ev("X01", "baseline", status_code=403, response_excerpt='{"error":"forbidden"}'),
    _ev(
        "X02",
        status_code=200,
        response_excerpt='{"id":3,"email":"b@lab.local","password":"<redacted:hash>","role":"admin"}',
    ),
    _ev(
        "X03",
        status_code=500,
        response_excerpt=(
            'SequelizeDatabaseError: SQLITE_ERROR: near "\'": syntax error '
            "at /app/routes/search.js:23"
        ),
    ),
    _ev("X04", status_code=200, response_excerpt="<p>Results for <aisec-m4rk3r></p>"),
    _ev("X05", status_code=200, response_excerpt="<p>Results for &lt;aisec-m4rk3r&gt;</p>"),
    _ev(
        "X06", status_code=200, response_excerpt=f'{{"token":"{JWT}","note":"internal 10.0.2.15"}}'
    ),
    _ev(
        "X07",
        status_code=200,
        response_excerpt="{}",
        response_headers={
            "access-control-allow-origin": "*",
            "access-control-allow-credentials": "true",
            "x-powered-by": "Express 4.17.1",
        },
    ),
]


@pytest.fixture
def tool() -> EvidenceAnalysisTool:
    return EvidenceAnalysisTool(owner_key="result_analyzer").bind(
        make_tool_context(evidence=EVIDENCE)
    )


def _types(out) -> dict[str, str]:  # type: ignore[no-untyped-def]
    return {i.type: i.strength for i in out.data.indicators}


def test_auth_bypass_and_data_exposure_against_baseline(tool) -> None:
    out = tool.invoke({"evidence_ref": "X02", "baseline_ref": "X01"})
    types = _types(out)
    assert types["auth_bypass_hint"] == "strong"  # baseline 403 -> test 200
    assert types["credential_material"] == "strong"  # already-redacted hash still counts
    assert types["sensitive_field"] == "medium"
    assert "personal_data" in types
    assert out.data.strongest == "strong"
    assert out.data.baseline_status_code == 403


def test_sql_error_and_stack_trace(tool) -> None:
    types = _types(tool.invoke({"evidence_ref": "X03"}))
    assert types["sql_error"] == "strong"
    assert types["stack_trace"] == "medium"


def test_reflection_encoded_vs_unencoded(tool) -> None:
    assert _types(tool.invoke({"evidence_ref": "X04"}))["reflection_unencoded"] == "strong"
    assert _types(tool.invoke({"evidence_ref": "X05"}))["reflection_encoded"] == "weak"


def test_secrets_missed_upstream_are_detected_but_never_returned(tool) -> None:
    out = tool.invoke({"evidence_ref": "X06"})
    assert out.data.unredacted_secrets_found >= 1
    assert "credential_material" in _types(out) and "internal_address" in _types(out)
    assert JWT not in tool._run(evidence_ref="X06")


def test_header_indicators(tool) -> None:
    types = _types(tool.invoke({"evidence_ref": "X07"}))
    assert types["permissive_cors"] == "strong"  # wildcard + credentials
    assert types["missing_security_header"] == "weak"
    assert types["version_disclosure"] == "weak"


@pytest.mark.parametrize(
    ("args", "code"),
    [
        ({"evidence_ref": "X99"}, "out_of_scope"),
        ({"evidence_ref": "X02", "baseline_ref": "X03"}, "invalid_input"),  # X03 is not a baseline
        ({"evidence_ref": "X02", "baseline_ref": "X02"}, "invalid_input"),
        ({"evidence_ref": "http://juice-shop/api"}, "invalid_input"),
        ({"evidence_ref": "X02", "raw_response": "x"}, "invalid_input"),
    ],
)
def test_invalid_requests(tool, args, code) -> None:
    out = tool.invoke(args)
    assert not out.ok and out.error.code == code


@pytest.mark.parametrize(
    ("text", "secret"),
    [
        (f"token={JWT}", JWT),
        ("Authorization: Bearer abcdef1234567890abcdef", "abcdef1234567890abcdef"),
        ('{"password": "hunter2!secret"}', "hunter2!secret"),
        ('{"hash": "0192023a7bbd73250516f069df18b500"}', "0192023a7bbd73250516f069df18b500"),
        ("key AKIAIOSFODNN7EXAMPLE used", "AKIAIOSFODNN7EXAMPLE"),
        ("$2b$12$" + "a" * 53, "a" * 53),
        ("-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----", "MIIabc"),
        ("api_key=sk_live_51abcdefghijklmnop", "sk_live_51abcdefghijklmnop"),
    ],
)
def test_redaction(text: str, secret: str) -> None:
    redacted, count = redact(text)
    assert secret not in redacted and count >= 1
