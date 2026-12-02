"""Shared building blocks for agent I/O contracts.

Rules for *agent output* models (anything used as ``output_pydantic``):

1. ``extra="forbid"`` -> the JSON schema has ``additionalProperties: false``.
2. No ``dict[...]`` fields and no defaults: CrewAI sends the schema to Ollama as
   an OpenAI *strict* ``response_format``; strict mode needs closed objects with
   every property required. ``tests/unit/test_contracts.py`` enforces this.
3. Closed enums for anything a later stage branches on. Enum *values* carry the
   human label (e.g. "API1:2023 Broken Object Level Authorization") because the
   model only sees the schema during constrained decoding.
4. Generous length bounds: they cap runaway output without truncating normal text.
5. No ``pattern`` (regex) or ``format`` constraints. A ``pattern`` in the
   response schema crashes Ollama 0.16.2's grammar sampler (SIGSEGV in
   ``common_sampler_csample``; verified). Exact values such as the endpoint
   path are checked by guardrails instead, which is stricter than a regex.
6. No ``maxLength`` / ``maxItems`` above 1500. llama.cpp rejects grammars whose
   repetition bounds exceed its "sane default" of 2000 ("number of repetitions
   exceeds sane defaults"), and Ollama 0.16.2 then crashes the runner instead of
   returning an error (verified with ``maxLength: 2048``).

These models move to the shared ``aisec_contracts`` package once other services
need them (docs/ARCHITECTURE.md §9).
"""

from __future__ import annotations

from enum import StrEnum
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, StringConstraints


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True, frozen=True)


ShortText = Annotated[str, StringConstraints(min_length=1, max_length=200)]
Text = Annotated[str, StringConstraints(min_length=1, max_length=600)]
LongText = Annotated[str, StringConstraints(min_length=1, max_length=1500)]
# Inputs only (never sent to the LLM as a schema): full regex validation.
PathTemplate = Annotated[
    str, StringConstraints(pattern=r"^/[A-Za-z0-9_\-./{}~%:]*$", max_length=300)
]
# Agent outputs: bounded string, no regex (see rule 5); guardrails compare it exactly.
PathText = Annotated[str, StringConstraints(min_length=1, max_length=300)]

HttpMethod = Literal["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]
ParamLocation = Literal["path", "query", "header", "cookie", "body"]
Level = Literal["low", "medium", "high"]
Severity = Literal["low", "medium", "high", "critical"]
Priority = Literal["P1", "P2", "P3"]
# Short references used inside prompts (E01, TC03, X07, F02); code maps them to stored ids.
Ref = Annotated[str, StringConstraints(min_length=1, max_length=12)]
DataType = Literal["string", "integer", "number", "boolean", "object", "array", "unknown"]
ParamSemantic = Literal[
    "object_identifier",
    "user_identifier",
    "url",
    "file",
    "pagination",
    "role_or_privilege",
    "free_text",
    "credential",
    "search_query",
    "other",
]
Sensitivity = Literal[
    "none",
    "personal_data",
    "credential",
    "security_token",
    "authorization",
    "internal_infrastructure",
    "financial",
    "other",
]
DetectorType = Literal[
    "status_differential",
    "auth_bypass",
    "cross_user_access",
    "error_signature",
    "reflection",
    "boolean_differential",
    "timing",
    "field_acceptance",
    "data_exposure",
    "canary_hit",
    "header_misconfig",
    "rate_limit_absent",
]


def category_by_code(code: str) -> OwaspApiCategory:
    """``"API3"`` or ``"API3:2023"`` -> OwaspApiCategory.API3."""
    key = code.split(":", 1)[0].strip().upper()
    try:
        return OwaspApiCategory[key]
    except KeyError as exc:
        raise ValueError(f"unknown OWASP API category code {code!r}") from exc


class OwaspApiCategory(StrEnum):
    """OWASP API Security Top 10 — 2023 edition."""

    API1 = "API1:2023 Broken Object Level Authorization"
    API2 = "API2:2023 Broken Authentication"
    API3 = "API3:2023 Broken Object Property Level Authorization"
    API4 = "API4:2023 Unrestricted Resource Consumption"
    API5 = "API5:2023 Broken Function Level Authorization"
    API6 = "API6:2023 Unrestricted Access to Sensitive Business Flows"
    API7 = "API7:2023 Server Side Request Forgery"
    API8 = "API8:2023 Security Misconfiguration"
    API9 = "API9:2023 Improper Inventory Management"
    API10 = "API10:2023 Unsafe Consumption of APIs"

    @property
    def code(self) -> str:
        return self.value.split(" ", 1)[0]

    @property
    def hint(self) -> str:
        return _OWASP_HINTS[self.name]

    @classmethod
    def prompt_list(cls) -> str:
        """Category list with one-line scope hints.

        Local models often remember the 2019 list (e.g. "Excessive Data Exposure",
        now part of API3:2023); the hints anchor them to the 2023 definitions.
        """
        return "\n".join(f"- {c.value}: {c.hint}" for c in cls)


_OWASP_HINTS: dict[str, str] = {
    "API1": "a user can access another user's objects by changing an object identifier (IDOR)",
    "API2": "missing or weak authentication, or flawed token / credential handling",
    "API3": (
        "the response exposes sensitive object properties (excessive data exposure) or the "
        "API accepts properties the user must not set (mass assignment)"
    ),
    "API4": "no limits on request rate, payload size, page size or expensive operations",
    "API5": "a user can call functions or administrative operations beyond their role",
    "API6": (
        "automated abuse of a legitimate business flow (e.g. buying out stock, mass sign-ups)"
    ),
    "API7": "the API fetches a URL supplied by the client",
    "API8": "missing hardening: verbose errors, permissive CORS, missing security headers",
    "API9": "undocumented, deprecated, debug or old-version endpoints",
    "API10": "the API trusts data received from third-party APIs without validating it",
}


# Severity bands shared by prompts and guardrails (CVSS v3 qualitative scale).
SEVERITY_SCORE_BANDS: dict[str, tuple[float, float]] = {
    "low": (0.0, 3.9),
    "medium": (4.0, 6.9),
    "high": (7.0, 8.9),
    "critical": (9.0, 10.0),
}


def severity_bands_prompt() -> str:
    return ", ".join(f"{k} = {lo}-{hi}" for k, (lo, hi) in SEVERITY_SCORE_BANDS.items())
