"""Redaction of secrets in HTTP response text before anything is shown to an agent.

Responses from lab targets can contain tokens, password hashes and keys.
Detectors may *note* that such material exists, but values are replaced with
typed markers (``<redacted:jwt>``) so they never reach prompts, logs or reports.
The markers themselves are recognised by the detectors, so evidence that the
gateway already redacted is still analysable.
"""

from __future__ import annotations

import re

_SECRET_KEYS = (
    r"password|passwd|pwd|pass|secret|client_secret|token|access_token|refresh_token|id_token|"
    r"api[_-]?key|apikey|authorization|cookie|session(?:_?id)?|totp(?:_?secret)?|private_key|otp"
)
_RULES: list[tuple[str, re.Pattern[str], str]] = [
    (
        "private_key",
        re.compile(
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.DOTALL
        ),
        "<redacted:private_key>",
    ),
    (
        "jwt",
        re.compile(r"\beyJ[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]*"),
        "<redacted:jwt>",
    ),
    ("bearer", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=\-]{8,}"), "Bearer <redacted>"),
    ("aws_key", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"), "<redacted:aws_key>"),
    ("bcrypt", re.compile(r"\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}"), "<redacted:hash>"),
    (
        "secret_value",
        re.compile(
            rf'(?i)(["\']?\b(?:{_SECRET_KEYS})\b["\']?\s*[:=]\s*)("(?:[^"\\]|\\.)*"|\'[^\']*\'|[^\s,&;}}\]]+)'
        ),
        r'\1"<redacted>"',
    ),
    (
        "hex_hash",
        re.compile(r"\b(?:[a-f0-9]{128}|[a-f0-9]{64}|[a-f0-9]{40}|[a-f0-9]{32})\b", re.IGNORECASE),
        "<redacted:hash>",
    ),
]
MARKER = re.compile(r"<redacted(?::([a-z_]+))?>|\"<redacted>\"")


def redact(text: str) -> tuple[str, int]:
    """Return ``(redacted_text, number_of_replacements)``."""
    total = 0
    for _name, pattern, replacement in _RULES:
        text, count = pattern.subn(replacement, text)
        total += count
    return text, total
