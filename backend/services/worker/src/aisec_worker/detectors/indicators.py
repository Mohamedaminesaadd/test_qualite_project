"""Deterministic security indicators in (sanitised) HTTP responses.

Each indicator says *what* was observed, how strong the observation is, and
shows a short redacted snippet. Indicators are evidence for the Result
Analyzer, not verdicts: an SQL error string, a missing header or a 200 where
the baseline returned 403 are facts; whether they constitute a vulnerability
is the analyst's call, bounded by its guardrail.
"""

from __future__ import annotations

import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from aisec_worker.agents.untrusted import sanitize_text
from aisec_worker.contracts.common import DetectorType
from aisec_worker.contracts.findings import ExecutionEvidence
from aisec_worker.detectors.redaction import MARKER, redact

IndicatorType = Literal[
    "sql_error",
    "stack_trace",
    "credential_material",
    "sensitive_field",
    "personal_data",
    "internal_address",
    "reflection_unencoded",
    "reflection_encoded",
    "status_anomaly",
    "auth_bypass_hint",
    "length_differential",
    "missing_security_header",
    "permissive_cors",
    "version_disclosure",
    "directory_listing",
]
Strength = Literal["weak", "medium", "strong"]

_SQL_ERRORS = re.compile(
    r"(?i)(you have an error in your sql syntax|sqlite_error|sqlite3\.operationalerror|"
    r"sqlitedb|sequelizedatabaseerror|unrecognized token|near \".{1,30}\": syntax error|"
    r"unclosed quotation mark|quoted string not properly terminated|pg::syntaxerror|"
    r"psycopg2\.|unterminated quoted string|ora-\d{5}|mysql_fetch|sqlstate\[|"
    r"microsoft ole db provider for sql server|syntax error at or near)"
)
_STACK_TRACES = re.compile(
    r"(traceback \(most recent call last\)|exception in thread|\bat java\.|\bat org\.|"
    r"at Object\.<anonymous>|at Module\._compile|node_modules/|"
    r"\bat [\w.$]+\([\w.]+\.(js|ts|java|cs):\d+|"
    r"\bat\s+/?[\w./\-]+\.(js|ts|mjs|py|java|rb|php|cs):\d+|"
    r"system\.nullreferenceexception|fatal error: .{0,80} on line \d+|stack trace:|"
    r"django\.core|werkzeug\.exceptions)",
    re.IGNORECASE,
)
_SENSITIVE_KEYS = re.compile(
    r'(?i)"(password|passwd|pwd|hash|password_?hash|secret|token|api_?key|totp_?secret|'
    r'private_?key|ssn|credit_?card|card_?number|cvv|iban)"\s*:'
)
_EMAIL = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
_PRIVATE_IP = re.compile(
    r"\b(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b"
)
_MARKER_UNENCODED = re.compile(r"<aisec-[A-Za-z0-9_\-]{1,64}>")
_MARKER_ENCODED = re.compile(r"&lt;aisec-[A-Za-z0-9_\-]{1,64}&gt;|\\u003caisec-")
_DIR_LISTING = re.compile(r"(?i)<title>\s*index of /|directory listing for")
_VERSIONED = re.compile(r"\d+\.\d+")
_SECURITY_HEADERS = ("x-content-type-options", "x-frame-options", "content-security-policy")


class Indicator(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    type: IndicatorType
    strength: Strength
    detail: str = Field(max_length=240)
    snippet: str | None = Field(default=None, max_length=160)
    related_detector: DetectorType | None = None


def _snippet(text: str, match: re.Match[str], width: int = 60) -> str:
    start, end = max(0, match.start() - width), min(len(text), match.end() + width)
    redacted, _ = redact(text[start:end])
    return sanitize_text(redacted, 160)


def _status_class(code: int | None) -> str:
    return f"{code // 100}xx" if code else "none"


def _body_indicators(text: str) -> list[Indicator]:
    found: list[Indicator] = []
    if m := _SQL_ERRORS.search(text):
        found.append(
            Indicator(
                type="sql_error",
                strength="strong",
                detail="Database error message in the response.",
                snippet=_snippet(text, m),
                related_detector="error_signature",
            )
        )
    if m := _STACK_TRACES.search(text):
        found.append(
            Indicator(
                type="stack_trace",
                strength="medium",
                detail="Stack trace or framework internals disclosed.",
                snippet=_snippet(text, m),
                related_detector="error_signature",
            )
        )
    keys = sorted({k.lower() for k in _SENSITIVE_KEYS.findall(text)})
    if keys:
        found.append(
            Indicator(
                type="sensitive_field",
                strength="medium",
                detail=f"Sensitive field name(s) in the response: {', '.join(keys[:8])}.",
                related_detector="data_exposure",
            )
        )
    markers = sorted({m.group(1) or "secret" for m in MARKER.finditer(text)})
    if markers:
        found.append(
            Indicator(
                type="credential_material",
                strength="strong",
                detail=f"Credential material present (already redacted: {', '.join(markers)}).",
                related_detector="data_exposure",
            )
        )
    else:
        _redacted, count = redact(text)
        if count:
            found.append(
                Indicator(
                    type="credential_material",
                    strength="strong",
                    detail=f"{count} credential-like value(s) found; values withheld.",
                    related_detector="data_exposure",
                )
            )
    emails = {e.lower() for e in _EMAIL.findall(text)}
    if emails:
        found.append(
            Indicator(
                type="personal_data",
                strength="weak" if len(emails) == 1 else "medium",
                detail=f"{len(emails)} distinct e-mail address(es) in the response.",
                related_detector="data_exposure",
            )
        )
    if m := _PRIVATE_IP.search(text):
        found.append(
            Indicator(
                type="internal_address",
                strength="weak",
                detail="Private IP address disclosed.",
                snippet=_snippet(text, m, 20),
                related_detector="data_exposure",
            )
        )
    if m := _MARKER_UNENCODED.search(text):
        found.append(
            Indicator(
                type="reflection_unencoded",
                strength="strong",
                detail="Injected marker reflected without HTML encoding.",
                snippet=_snippet(text, m, 30),
                related_detector="reflection",
            )
        )
    elif _MARKER_ENCODED.search(text):
        found.append(
            Indicator(
                type="reflection_encoded",
                strength="weak",
                detail="Injected marker reflected but encoded (likely safe).",
                related_detector="reflection",
            )
        )
    if m := _DIR_LISTING.search(text):
        found.append(
            Indicator(
                type="directory_listing",
                strength="medium",
                detail="Directory listing exposed.",
                snippet=_snippet(text, m),
                related_detector="data_exposure",
            )
        )
    return found


def _header_indicators(headers: dict[str, str], body: str) -> list[Indicator]:
    if not headers:
        return []
    h = {k.lower(): v for k, v in headers.items()}
    found: list[Indicator] = []
    missing = [name for name in _SECURITY_HEADERS if name not in h]
    if missing:
        found.append(
            Indicator(
                type="missing_security_header",
                strength="weak",
                detail=f"Missing security header(s): {', '.join(missing)}.",
                related_detector="header_misconfig",
            )
        )
    origin = h.get("access-control-allow-origin", "")
    credentials = h.get("access-control-allow-credentials", "").lower() == "true"
    if origin == "*" and credentials:
        found.append(
            Indicator(
                type="permissive_cors",
                strength="strong",
                detail="Wildcard CORS origin combined with credentials.",
                related_detector="header_misconfig",
            )
        )
    elif origin == "*":
        found.append(
            Indicator(
                type="permissive_cors",
                strength="weak",
                detail="Wildcard CORS origin.",
                related_detector="header_misconfig",
            )
        )
    elif "aisec-canary" in origin.lower() or "canary" in origin.lower():
        found.append(
            Indicator(
                type="permissive_cors",
                strength="strong" if credentials else "medium",
                detail="Foreign (canary) origin reflected in Access-Control-Allow-Origin.",
                related_detector="header_misconfig",
            )
        )
    for name in ("server", "x-powered-by", "x-aspnet-version"):
        value = h.get(name, "")
        if value and _VERSIONED.search(value):
            found.append(
                Indicator(
                    type="version_disclosure",
                    strength="weak",
                    detail=f"{name} discloses a version: {sanitize_text(value, 60)}.",
                    related_detector="header_misconfig",
                )
            )
    return found


def _baseline_indicators(
    test: ExecutionEvidence, baseline: ExecutionEvidence | None
) -> list[Indicator]:
    if baseline is None or test.status_code is None or baseline.status_code is None:
        return []
    found: list[Indicator] = []
    t, b = test.status_code, baseline.status_code
    if b in (401, 403) and 200 <= t < 300:
        found.append(
            Indicator(
                type="auth_bypass_hint",
                strength="strong",
                detail=f"Baseline was {b} but the test request succeeded with {t}.",
                related_detector="auth_bypass",
            )
        )
    elif _status_class(t) != _status_class(b):
        strength: Strength = "medium" if t >= 500 else "weak"
        found.append(
            Indicator(
                type="status_anomaly",
                strength=strength,
                detail=f"Status changed from {b} (baseline) to {t}.",
                related_detector="status_differential",
            )
        )
    lt, lb = len(test.response_excerpt), len(baseline.response_excerpt)
    if max(lt, lb) >= 50 and abs(lt - lb) / max(lt, lb) > 0.3:
        found.append(
            Indicator(
                type="length_differential",
                strength="weak",
                detail=f"Response size differs from baseline by {abs(lt - lb) * 100 // max(lt, lb)}"
                "%.",
                related_detector="boolean_differential",
            )
        )
    return found


def analyze_evidence(
    test: ExecutionEvidence, baseline: ExecutionEvidence | None = None
) -> list[Indicator]:
    body = test.response_excerpt
    indicators = _body_indicators(body)
    indicators += _header_indicators(dict(test.response_headers), body)
    indicators += _baseline_indicators(test, baseline)
    if (
        test.status_code
        and test.status_code >= 500
        and not any(i.type in ("sql_error", "stack_trace") for i in indicators)
    ):
        indicators.append(
            Indicator(
                type="status_anomaly",
                strength="weak",
                detail=f"Server error {test.status_code} without disclosed details.",
                related_detector="error_signature",
            )
        )
    return indicators
