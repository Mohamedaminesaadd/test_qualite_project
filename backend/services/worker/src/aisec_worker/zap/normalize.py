"""Normalisation of OWASP ZAP alerts into scope-checked, agent-safe records.

Input is ZAP's alert JSON as returned by its API (``/JSON/alert/view/alerts/``)
and relayed by the execution gateway. Output records:

* contain **no hosts, URLs or query values**, only the path and the matching
  inventory endpoint ref;
* drop alerts whose host is not one of the lab target's hosts (counted, never
  shown);
* never include ZAP's ``attack`` strings (only whether one was used), and
  redact and truncate evidence;
* are de-duplicated by (plugin, endpoint/path, method, parameter).
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from typing import Any, Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field

from aisec_worker.agents.untrusted import sanitize_text
from aisec_worker.contracts.recon import InventoryEndpoint
from aisec_worker.detectors.redaction import redact

ZapRisk = Literal["informational", "low", "medium", "high"]
ZapConfidence = Literal["false_positive", "low", "medium", "high", "confirmed"]
RISK_ORDER: dict[str, int] = {"informational": 0, "low": 1, "medium": 2, "high": 3}

_RISK_NAMES = {
    "informational": "informational",
    "info": "informational",
    "low": "low",
    "medium": "medium",
    "high": "high",
}
_RISK_CODES = {"0": "informational", "1": "low", "2": "medium", "3": "high"}
_CONF_NAMES = {
    "false positive": "false_positive",
    "low": "low",
    "medium": "medium",
    "high": "high",
    "confirmed": "confirmed",
}
_CONF_CODES = {"0": "false_positive", "1": "low", "2": "medium", "3": "high", "4": "confirmed"}
_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}


class ZapAlert(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    alert_ref: str
    plugin_id: int
    name: str = Field(max_length=150)
    risk: ZapRisk
    confidence: ZapConfidence
    cwe_id: int | None
    wasc_id: int | None
    method: str
    path: str = Field(max_length=300)
    endpoint_ref: str | None
    param: str | None = Field(default=None, max_length=100)
    attack_used: bool
    evidence_snippet: str | None = Field(default=None, max_length=160)
    description: str = Field(max_length=300)
    solution: str = Field(max_length=300)
    occurrences: int = Field(ge=1)


class NormalizationResult(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    alerts: list[ZapAlert]
    dropped_out_of_scope: int
    dropped_invalid: int


def _template_regex(path_template: str) -> re.Pattern[str]:
    parts = re.split(r"(\{[^{}]+\})", path_template.rstrip("/") or "/")
    body = "".join("[^/]+" if p.startswith("{") else re.escape(p) for p in parts)
    return re.compile(f"^{body}/?$")


def _match_endpoint(
    path: str, method: str, matchers: Sequence[tuple[InventoryEndpoint, re.Pattern[str]]]
) -> str | None:
    candidates = [ep for ep, rx in matchers if rx.match(path)]
    for ep in candidates:
        if ep.method == method:
            return ep.ref
    return candidates[0].ref if candidates else None


def _int_or_none(value: Any) -> int | None:
    try:
        number = int(str(value).strip())
    except (TypeError, ValueError):
        return None
    return number if number > 0 else None


def _risk(raw: Mapping[str, Any]) -> ZapRisk | None:
    name = str(raw.get("risk", "")).strip().lower()
    return _RISK_NAMES.get(name) or _RISK_CODES.get(str(raw.get("riskcode", "")).strip())  # type: ignore[return-value]


def _confidence(raw: Mapping[str, Any]) -> ZapConfidence:
    name = str(raw.get("confidence", "")).strip().lower()
    return _CONF_NAMES.get(name) or _CONF_CODES.get(name, "low")  # type: ignore[return-value]


def normalize_alerts(
    raw_alerts: Iterable[Mapping[str, Any]],
    *,
    allowed_hosts: Iterable[str],
    inventory: Sequence[InventoryEndpoint],
    limit: int = 2000,
) -> NormalizationResult:
    hosts = {h.lower() for h in allowed_hosts}
    matchers = [(ep, _template_regex(ep.path)) for ep in inventory]
    merged: dict[tuple[Any, ...], dict[str, Any]] = {}
    out_of_scope = invalid = 0

    for index, raw in enumerate(raw_alerts):
        if index >= limit:
            break
        if not isinstance(raw, Mapping):
            invalid += 1
            continue
        try:
            parts = urlsplit(str(raw.get("url", "")))
        except ValueError:
            invalid += 1
            continue
        if not parts.hostname or parts.hostname.lower() not in hosts:
            out_of_scope += 1
            continue
        plugin_id = _int_or_none(raw.get("pluginId") or raw.get("pluginid"))
        risk = _risk(raw)
        if plugin_id is None or risk is None:
            invalid += 1
            continue
        method = str(raw.get("method", "GET")).upper()
        method = method if method in _METHODS else "GET"
        path = sanitize_text(parts.path or "/", 300)
        endpoint_ref = _match_endpoint(parts.path or "/", method, matchers)
        param = sanitize_text(raw.get("param", ""), 100) or None
        key = (plugin_id, endpoint_ref or path, method, param)
        if key in merged:
            merged[key]["occurrences"] += 1
            continue
        evidence = str(raw.get("evidence", "") or "")
        snippet = sanitize_text(redact(evidence)[0], 160) if evidence else None
        merged[key] = {
            "plugin_id": plugin_id,
            "name": sanitize_text(raw.get("alert") or raw.get("name") or "ZAP alert", 150),
            "risk": risk,
            "confidence": _confidence(raw),
            "cwe_id": _int_or_none(raw.get("cweid")),
            "wasc_id": _int_or_none(raw.get("wascid")),
            "method": method,
            "path": path,
            "endpoint_ref": endpoint_ref,
            "param": param,
            "attack_used": bool(str(raw.get("attack", "") or "").strip()),
            "evidence_snippet": snippet or None,
            "description": sanitize_text(redact(str(raw.get("description", "")))[0], 300) or "-",
            "solution": sanitize_text(redact(str(raw.get("solution", "")))[0], 300) or "-",
            "occurrences": 1,
        }

    ordered = sorted(
        merged.values(), key=lambda a: (-RISK_ORDER[a["risk"]], a["plugin_id"], a["path"])
    )
    alerts = [ZapAlert(alert_ref=f"Z{i:02d}", **a) for i, a in enumerate(ordered, 1)]
    return NormalizationResult(
        alerts=alerts, dropped_out_of_scope=out_of_scope, dropped_invalid=invalid
    )
