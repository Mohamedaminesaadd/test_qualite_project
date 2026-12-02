"""Redaction of anything persisted or audited (tokens, passwords, keys, hashes)."""

from __future__ import annotations

import re
from typing import Any

from aisec_worker.detectors.redaction import redact

MAX_STRING = 20_000


def redact_text(value: str, limit: int = MAX_STRING) -> str:
    text, _ = redact(value[: limit * 2])
    return text[:limit]


def redact_json(value: Any, *, limit: int = MAX_STRING, depth: int = 0) -> Any:
    """Redact every string leaf of a JSON-compatible structure (keeps it valid JSON)."""
    if depth > 12:
        return "<nested>"
    if isinstance(value, str):
        return redact_text(value, limit)
    if isinstance(value, dict):
        return {str(k): redact_json(v, limit=limit, depth=depth + 1) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [redact_json(v, limit=limit, depth=depth + 1) for v in value]
    return value


# High-confidence secret material only: safe to apply to structured documents (an OpenAPI
# YAML stays valid), unlike the generic "key: value" rule used for free text.
_DOCUMENT_RULES: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.DOTALL
        ),
        "<redacted:private_key>",
    ),
    (re.compile(r"\beyJ[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]*"), "<redacted:jwt>"),
    (re.compile(r"(?i)\bbearer\s+(?!<)[A-Za-z0-9._~+/=\-]{16,}"), "Bearer <redacted>"),
    (re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"), "<redacted:aws_key>"),
    (
        re.compile(
            r"\b(ghp|gho|ghs|github_pat|glpat|xox[abp]|sk-(?:live|proj))[_-][A-Za-z0-9_\-]{16,}"
        ),
        "<redacted:token>",
    ),
]


def redact_document(text: str) -> str:
    for pattern, replacement in _DOCUMENT_RULES:
        text = pattern.sub(replacement, text)
    return text
