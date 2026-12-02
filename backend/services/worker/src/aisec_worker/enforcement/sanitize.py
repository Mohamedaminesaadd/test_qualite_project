"""Evidence sanitisation: what of a lab response may be stored and shown to agents.

* Only allowlisted response headers are kept. ``Set-Cookie`` is reduced to the
  cookie name and its security attributes (never the value).
* Bodies are decoded leniently, stripped of control characters, cut to a fixed
  size, secret-redacted (tokens, hashes, keys) and scrubbed of the vault's own
  credentials.
* A redirect ``Location`` is kept only as a same-origin path; anything else is
  replaced by a marker.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable

from aisec_worker.detectors.redaction import redact

HEADER_ALLOWLIST = frozenset(
    {
        "content-type", "content-length", "server", "x-powered-by", "www-authenticate",
        "access-control-allow-origin", "access-control-allow-credentials",
        "access-control-allow-methods", "access-control-allow-headers", "strict-transport-security",
        "content-security-policy", "x-frame-options", "x-content-type-options", "referrer-policy",
        "permissions-policy", "cache-control", "retry-after", "x-ratelimit-limit",
        "x-ratelimit-remaining", "ratelimit-limit", "ratelimit-remaining", "vary", "allow",
        "location", "set-cookie", "x-aisec-simulated",
    }
)  # fmt: skip
MAX_EXCERPT = 4000
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_COOKIE_FLAGS = ("httponly", "secure", "samesite", "path", "domain", "max-age", "expires")

Scrub = Callable[[str], str]


def _identity(text: str) -> str:
    return text


def summarize_set_cookie(value: str) -> str:
    parts = [p.strip() for p in value.split(";")]
    name = parts[0].split("=", 1)[0][:60] if parts and parts[0] else "?"
    flags = []
    for attr in parts[1:]:
        key = attr.split("=", 1)[0].strip().lower()
        if key in ("httponly", "secure"):
            flags.append(key)
        elif key == "samesite":
            flags.append(attr.replace(" ", "")[:20].lower())
    return f"{name}=<redacted>; " + "; ".join(flags) if flags else f"{name}=<redacted>"


def sanitize_headers(
    headers: Iterable[tuple[str, str]], *, scrub: Scrub = _identity, location: str | None = None
) -> dict[str, str]:
    out: dict[str, str] = {}
    for raw_name, raw_value in headers:
        name = raw_name.lower()
        if name not in HEADER_ALLOWLIST or len(out) >= 40:
            continue
        if name == "set-cookie":
            value = summarize_set_cookie(raw_value)
            out[name] = f"{out[name]}, {value}"[:1000] if name in out else value
            continue
        if name == "location":
            value = location if location is not None else "<redirect location withheld>"
        else:
            value, _ = redact(scrub(_CONTROL.sub("", raw_value))[:1000])
        out[name] = value[:1000]
    return out


def sanitize_body(raw: bytes, *, scrub: Scrub = _identity, max_chars: int = MAX_EXCERPT) -> str:
    text = raw[: max_chars * 4].decode("utf-8", errors="replace")
    text = _CONTROL.sub("", text)
    text, _ = redact(scrub(text))
    return text[:max_chars]
