"""Deterministic endpoint characterisation (no LLM, no network).

Turns one inventory endpoint into facts a security analyst needs: whether it
changes state, which parameters select objects or carry URLs, which operations
are sensitive (authentication, administration, payment, ...), which response
fields are sensitive, and which OWASP API Top 10 (2023) categories are worth
examining, each with the reasons that triggered it. The rules are simple and
explainable on purpose: they *suggest* where to look; the Security Analyst
agent decides.
"""

from __future__ import annotations

import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from aisec_worker.contracts.common import OwaspApiCategory
from aisec_worker.contracts.recon import InventoryEndpoint

SensitiveOperation = Literal[
    "authentication",
    "password_management",
    "user_management",
    "administration",
    "payment",
    "file_upload",
    "data_export",
    "deletion",
    "registration",
    "legacy_version",
]
Strength = Literal["low", "medium", "high"]

_STATE_CHANGING = {"POST", "PUT", "PATCH", "DELETE"}
_OPERATION_RULES: list[tuple[SensitiveOperation, re.Pattern[str]]] = [
    (
        "authentication",
        re.compile(r"(?i)/(login|signin|sign-in|auth|token|oauth|session|logout|2fa|mfa)\b"),
    ),
    ("password_management", re.compile(r"(?i)(password|passwd|reset|forgot|change-?password)")),
    ("user_management", re.compile(r"(?i)/(users?|accounts?|profiles?|members?|customers?)\b")),
    (
        "administration",
        re.compile(
            r"(?i)/(admin|administration|internal|manage|management|config|settings|debug)\b"
        ),
    ),
    (
        "payment",
        re.compile(r"(?i)(payment|checkout|order|basket|cart|wallet|card|invoice|refund|coupon)"),
    ),
    ("file_upload", re.compile(r"(?i)(upload|file|attachment|avatar|image|import)")),
    ("data_export", re.compile(r"(?i)(export|download|backup|dump|report)")),
    ("registration", re.compile(r"(?i)(register|signup|sign-up)")),
    ("legacy_version", re.compile(r"(?i)/(v0|v1|old|legacy|beta|deprecated)(/|$)")),
]
_URL_NAMES = re.compile(
    r"(?i)^(url|uri|link|href|callback|webhook|redirect|return_?to|next|dest|destination|target|image_?url|feed|endpoint|host)$"
)
_FILE_NAMES = re.compile(r"(?i)(file|upload|attachment|document|avatar)")
_PRIVILEGE_NAMES = re.compile(
    r"(?i)^(role|roles|is_?admin|admin|permissions?|privileges?|group|groups|scope|is_?staff|is_?superuser|deluxe|tier|plan|verified)$"
)
_PAGINATION_NAMES = re.compile(
    r"(?i)^(limit|page|page_?size|per_?page|size|offset|count|max|top|take)$"
)
_ID_NAMES = re.compile(r"(?i)(^id$|_id$|Id$|^uuid$|^guid$)")
_FREE_TEXT_NAMES = re.compile(
    r"(?i)^(q|query|search|filter|keyword|comment|message|text|name|description)$"
)


class CategoryHint(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    category: OwaspApiCategory
    strength: Strength
    reasons: list[str] = Field(max_length=6)


class EndpointCharacteristics(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    endpoint_ref: str
    method: str
    path: str
    state_changing: bool
    auth_required: bool
    sensitive_operations: list[SensitiveOperation]
    object_identifier_params: list[str]
    url_like_params: list[str]
    file_params: list[str]
    privilege_fields: list[str]
    pagination_params: list[str]
    free_text_inputs: list[str]
    sensitive_response_fields: list[str]
    candidate_categories: list[CategoryHint]


def _leaf(name: str) -> str:
    return name.rsplit(".", 1)[-1].removesuffix("[]")


def characterize(endpoint: InventoryEndpoint) -> EndpointCharacteristics:
    params = endpoint.parameters
    request_names = [f.name for f in endpoint.request_fields]
    all_inputs = [p.name for p in params] + request_names

    object_ids = sorted(
        {
            p.name
            for p in params
            if p.semantic in ("object_identifier", "user_identifier") or _ID_NAMES.search(p.name)
        }
        | {n for n in request_names if _ID_NAMES.search(_leaf(n))}
    )
    url_like = sorted(
        {p.name for p in params if p.semantic == "url" or _URL_NAMES.match(p.name)}
        | {n for n in request_names if _URL_NAMES.match(_leaf(n))}
    )
    file_params = sorted(
        {p.name for p in params if p.semantic == "file" or _FILE_NAMES.search(p.name)}
        | {n for n in request_names if _FILE_NAMES.search(_leaf(n))}
    )
    privilege = sorted(
        {n for n in request_names if _PRIVILEGE_NAMES.match(_leaf(n))}
        | {p.name for p in params if p.semantic == "role_or_privilege"}
    )
    pagination = sorted({n for n in all_inputs if _PAGINATION_NAMES.match(_leaf(n))})
    free_text = sorted(
        {
            p.name
            for p in params
            if p.semantic in ("free_text", "search_query") or _FREE_TEXT_NAMES.match(p.name)
        }
        | {n for n in request_names if _FREE_TEXT_NAMES.match(_leaf(n))}
    )
    sensitive_fields = sorted({f.name for f in endpoint.response_fields if f.sensitivity != "none"})

    operations: list[SensitiveOperation] = [
        op for op, rx in _OPERATION_RULES if rx.search(endpoint.path)
    ]
    if endpoint.method == "DELETE":
        operations.append("deletion")
    if file_params and "file_upload" not in operations and endpoint.method in _STATE_CHANGING:
        operations.append("file_upload")
    operations = sorted(set(operations))  # type: ignore[assignment]

    path_ids = [p.name for p in params if p.location == "path" and p.name in object_ids]
    hints = _hints(
        endpoint,
        operations,
        object_ids,
        path_ids,
        url_like,
        privilege,
        pagination,
        free_text,
        sensitive_fields,
        file_params,
    )

    return EndpointCharacteristics(
        endpoint_ref=endpoint.ref,
        method=endpoint.method,
        path=endpoint.path,
        state_changing=endpoint.method in _STATE_CHANGING,
        auth_required=endpoint.auth_required,
        sensitive_operations=operations,
        object_identifier_params=object_ids,
        url_like_params=url_like,
        file_params=file_params,
        privilege_fields=privilege,
        pagination_params=pagination,
        free_text_inputs=free_text,
        sensitive_response_fields=sensitive_fields,
        candidate_categories=hints,
    )


def _hints(
    ep: InventoryEndpoint,
    operations: list[SensitiveOperation],
    object_ids: list[str],
    path_ids: list[str],
    url_like: list[str],
    privilege: list[str],
    pagination: list[str],
    free_text: list[str],
    sensitive_fields: list[str],
    file_params: list[str],
) -> list[CategoryHint]:
    found: dict[OwaspApiCategory, tuple[Strength, list[str]]] = {}

    def add(cat: OwaspApiCategory, strength: Strength, reason: str) -> None:
        order = {"low": 0, "medium": 1, "high": 2}
        current = found.get(cat)
        if current is None:
            found[cat] = (strength, [reason])
        else:
            best = strength if order[strength] > order[current[0]] else current[0]
            found[cat] = (best, [*current[1], reason][:6])

    if path_ids:
        add(
            OwaspApiCategory.API1,
            "high" if ep.auth_required else "medium",
            f"object identifier(s) in the path: {', '.join(path_ids)}",
        )
    elif object_ids:
        add(OwaspApiCategory.API1, "medium", f"object identifier input(s): {', '.join(object_ids)}")
    if "authentication" in operations or "password_management" in operations:
        add(OwaspApiCategory.API2, "high", "authentication or credential management operation")
    if not ep.auth_required and (
        set(operations) & {"user_management", "administration", "payment", "data_export"}
    ):
        add(OwaspApiCategory.API2, "high", "sensitive operation reachable without authentication")
    if sensitive_fields:
        add(
            OwaspApiCategory.API3,
            "high" if len(sensitive_fields) > 1 else "medium",
            f"sensitive response field(s): {', '.join(sensitive_fields[:5])}",
        )
    if privilege and ep.method in _STATE_CHANGING:
        add(
            OwaspApiCategory.API3,
            "high",
            f"privilege field(s) accepted in the request: {', '.join(privilege)}",
        )
    if pagination:
        add(
            OwaspApiCategory.API4,
            "medium",
            f"client-controlled size/paging input(s): {', '.join(pagination)}",
        )
    if "file_upload" in operations or file_params:
        add(OwaspApiCategory.API4, "medium", "file handling can be resource intensive")
    if not ep.auth_required and ep.method == "GET" and "search" in ep.path.lower():
        add(OwaspApiCategory.API4, "low", "unauthenticated search endpoint (rate limiting)")
    if "administration" in operations:
        add(OwaspApiCategory.API5, "high", "administrative function")
    if "user_management" in operations and ep.method in _STATE_CHANGING:
        add(OwaspApiCategory.API5, "medium", "state-changing user management function")
    if set(operations) & {"payment", "registration"}:
        add(OwaspApiCategory.API6, "medium", "business flow that can be automated or abused")
    if url_like:
        add(OwaspApiCategory.API7, "high", f"URL-like input(s): {', '.join(url_like)}")
    if free_text:
        add(
            OwaspApiCategory.API8,
            "medium",
            f"free-text input(s) worth probing for injection: {', '.join(free_text)}",
        )
    add(OwaspApiCategory.API8, "low", "security headers and error handling apply to every endpoint")
    if "legacy_version" in operations:
        add(OwaspApiCategory.API9, "medium", "legacy or versioned path segment")

    return [
        CategoryHint(category=cat, strength=strength, reasons=reasons)
        for cat, (strength, reasons) in sorted(
            found.items(), key=lambda kv: list(OwaspApiCategory).index(kv[0])
        )
    ]
