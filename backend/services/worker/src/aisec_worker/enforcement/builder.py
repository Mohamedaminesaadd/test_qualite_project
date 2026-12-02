"""Builds a ``PlannedRequest`` from an approved test, by code, with synthetic data only.

Inputs are the endpoint's method and path template, the test's mutations as
resolved by the PayloadPolicy, and synthetic defaults: the acting profile's
own synthetic object id for path parameters it does not mutate, and fixed
neutral values for other required parameters. Path parameter values are fully
percent-encoded (``/`` included), so a value can never add path segments; the
RequestPolicy then rejects encoded separators and dots in paths.
"""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import quote

from aisec_worker.contracts.recon import InventoryEndpoint
from aisec_worker.enforcement.payload_policy import ResolvedMutation
from aisec_worker.enforcement.request_policy import BODY_METHODS, PlannedRequest, template_params

USER_AGENT = "aisec-lab-executor/1.0"
_SYNTHETIC_DEFAULTS = {"integer": "1", "number": "1", "boolean": "true", "string": "aisec-sample"}


def _json_value(value: str) -> Any:
    stripped = value.strip()
    if stripped[:1] in ("{", "[") or stripped in ("true", "false", "null"):
        try:
            return json.loads(stripped)
        except ValueError:
            return value
    if stripped.lstrip("-").isdigit() and len(stripped) <= 18:
        return int(stripped)
    return value


def _set_nested(target: dict[str, Any], dotted: str, value: Any) -> None:
    parts = [p.removesuffix("[]") for p in dotted.split(".") if p]
    node = target
    for part in parts[:-1]:
        nxt = node.get(part)
        if not isinstance(nxt, dict):
            nxt = node[part] = {}
        node = nxt
    if parts:
        node[parts[-1]] = value


def build_request(
    *,
    target_id: str,
    scan_id: str,
    endpoint: InventoryEndpoint,
    auth_profile: str,
    mutations: tuple[ResolvedMutation, ...],
    object_ids: dict[str, str],
) -> PlannedRequest:
    method = endpoint.method.upper()
    by_location: dict[str, dict[str, str]] = {"path": {}, "query": {}, "header": {}, "body": {}}
    for m in mutations:
        by_location[m.location][m.name] = m.value

    own_id = object_ids.get(auth_profile) or next(iter(object_ids.values()), "1")
    path = endpoint.path
    for name in template_params(endpoint.path):
        value = by_location["path"].get(name, own_id)
        path = path.replace("{" + name + "}", quote(value, safe=""), 1)

    query: dict[str, str] = {}
    for param in endpoint.parameters:
        if param.location == "query" and param.required:
            query[param.name] = _SYNTHETIC_DEFAULTS.get(param.data_type, "aisec-sample")
    query.update(by_location["query"])

    headers = {"User-Agent": USER_AGENT, "Accept": "application/json", "X-AISec-Scan": scan_id}
    headers.update(by_location["header"])

    body: bytes | None = None
    content_type: str | None = None
    if method in BODY_METHODS:
        document: dict[str, Any] = {}
        for name, value in by_location["body"].items():
            _set_nested(document, name, _json_value(value))
        body = json.dumps(document, separators=(",", ":")).encode()
        content_type = "application/json"

    return PlannedRequest(
        target_id=target_id,
        method=method,
        path_template=endpoint.path,
        path=path,
        query=tuple(sorted(query.items())),
        headers=tuple(headers.items()),
        body=body,
        content_type=content_type,
        auth_profile=auth_profile,
    )
