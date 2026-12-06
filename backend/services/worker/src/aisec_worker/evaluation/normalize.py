"""Normalisation of both systems' outputs into comparable, de-duplicated detections.

A detection is identified by (category, method, endpoint template, parameter, check). The
check is the ZAP rule (plugin id) for ZAP alerts; AI findings are already one claimed
weakness each, so their check is empty. References (CWE, ZAP plugin, catalogue technique)
and evidence are kept for matching and for the report. Raw results with the same identity
(the same ZAP rule firing on the same endpoint for every request, or two AI findings on
the same parameter) are merged into one detection with an occurrence count. Different
ZAP rules on one endpoint stay separate claims (e.g. missing CSP and permissive CORS are
two ground-truth entries); if they claim the same entry, matching counts one TP and the
rest as duplicates: duplicates are never independent findings.

Only results that claim a vulnerability count: AI findings classified ``confirmed`` or
``potential`` (never ``false_positive``/``inconclusive``); ZAP alerts with risk above
``informational`` and confidence above ``false_positive``. Excluded results are kept with
the reason, so the raw data stays complete.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable, Mapping, Sequence
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from aisec_worker.evaluation.taxonomy import zap_category

System = Literal["ai", "zap"]
AI_REPORTED = {"confirmed", "potential"}


class Detection(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    system: System
    category: str | None
    method: str
    endpoint: str
    parameter: str | None
    cwe: tuple[int, ...] = ()
    zap_plugins: tuple[int, ...] = ()
    techniques: tuple[str, ...] = ()
    evidence: tuple[str, ...] = Field(default=(), description="Evidence refs / snippet digests.")
    occurrences: int = 1
    source_ids: tuple[str, ...] = ()
    label: str = ""
    check: str | None = Field(default=None, description="ZAP rule (zap:<plugin>); None for AI.")

    @property
    def key(self) -> tuple[str | None, str, str, str | None, str | None]:
        parameter = (self.parameter or "").lower() or None
        return (self.category, self.method, self.endpoint, parameter, self.check)


class Excluded(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    system: System
    source_id: str
    reason: str
    label: str = ""


def template_regex(template: str) -> re.Pattern[str]:
    parts = re.split(r"(\{[^{}]+\})", template.rstrip("/") or "/")
    return re.compile(
        "^" + "".join("[^/]+" if p.startswith("{") else re.escape(p) for p in parts) + "/?$"
    )


def endpoint_resolver(operations: Iterable[tuple[str, str]]) -> Any:
    """Concrete path (+ method) -> path template of the specification (or the path itself)."""
    compiled = [(m, p, template_regex(p)) for m, p in operations]

    def resolve(method: str, path: str) -> str:
        candidates = [(m, p) for m, p, rx in compiled if rx.match(path)]
        exact = [p for m, p in candidates if m == method]
        return (exact or [p for _m, p in candidates] or [path])[0]

    return resolve


def merge(detections: Iterable[Detection]) -> list[Detection]:
    merged: dict[tuple[Any, ...], Detection] = {}
    for d in detections:
        current = merged.get(d.key)
        if current is None:
            merged[d.key] = d
            continue
        merged[d.key] = current.model_copy(
            update={
                "occurrences": current.occurrences + d.occurrences,
                "cwe": tuple(sorted({*current.cwe, *d.cwe})),
                "zap_plugins": tuple(sorted({*current.zap_plugins, *d.zap_plugins})),
                "techniques": tuple(sorted({*current.techniques, *d.techniques})),
                "evidence": tuple(dict.fromkeys((*current.evidence, *d.evidence)))[:20],
                "source_ids": tuple(dict.fromkeys((*current.source_ids, *d.source_ids))),
            }
        )
    return sorted(
        merged.values(),
        key=lambda d: (d.category or "", d.endpoint, d.method, d.parameter or "", d.check or ""),
    )


# -- OWASP ZAP -------------------------------------------------------------------------------


def from_zap(
    alerts: Sequence[Mapping[str, Any]],
    *,
    operations: Iterable[tuple[str, str]],
    count_informational: bool = False,
) -> tuple[list[Detection], list[Excluded]]:
    """``alerts``: ZAP alerts already normalised by aisec_worker.zap.normalize (ZapAlert)."""
    resolve = endpoint_resolver(operations)
    detections, excluded = [], []
    for alert in alerts:
        ref = str(alert.get("alert_ref", "?"))
        label = str(alert.get("name", ""))
        if alert.get("confidence") == "false_positive":
            excluded.append(
                Excluded(
                    system="zap", source_id=ref, reason="confidence false_positive", label=label
                )
            )
            continue
        if alert.get("risk") == "informational" and not count_informational:
            excluded.append(
                Excluded(system="zap", source_id=ref, reason="informational", label=label)
            )
            continue
        plugin, cwe = alert.get("plugin_id"), alert.get("cwe_id")
        method = str(alert.get("method", "GET")).upper()
        snippet = str(alert.get("evidence_snippet") or "")
        detections.append(
            Detection(
                system="zap",
                category=zap_category(plugin, cwe),
                method=method,
                endpoint=resolve(method, str(alert.get("path", "/"))),
                parameter=alert.get("param") or None,
                cwe=(int(cwe),) if cwe else (),
                zap_plugins=(int(plugin),) if plugin else (),
                evidence=(f"zap:{hashlib.sha256(snippet.encode()).hexdigest()[:12]}",)
                if snippet
                else (),
                occurrences=int(alert.get("occurrences", 1) or 1),
                source_ids=(ref,),
                label=label,
                check=f"zap:{plugin}" if plugin else None,
            )
        )
    return merge(detections), excluded


# -- AI multi-agent system -------------------------------------------------------------------


def from_ai(export: Mapping[str, Any]) -> tuple[list[Detection], list[Excluded]]:
    """``export``: GET /api/v1/scans/{id}/export (vulnerabilities, scenarios, endpoints)."""
    scenarios = {s["ref"]: s for s in export.get("scenarios", [])}
    detections, excluded = [], []
    for v in export.get("vulnerabilities", []):
        ref, label = str(v["ref"]), str(v.get("title", ""))
        if v.get("classification") not in AI_REPORTED:
            excluded.append(
                Excluded(
                    system="ai",
                    source_id=ref,
                    reason=f"classification {v.get('classification')}",
                    label=label,
                )
            )
            continue
        tests = [scenarios[t] for t in v.get("test_refs", []) if t in scenarios]
        params = [
            m["name"]
            for t in tests
            for m in t.get("mutations", [])
            if m.get("location") != "header"
        ]
        detections.append(
            Detection(
                system="ai",
                category=v["category"],
                method=str(v["method"]).upper(),
                endpoint=v["path"],
                parameter=params[0] if params else None,
                techniques=tuple(sorted({t["technique_id"] for t in tests})),
                evidence=tuple(v.get("evidence_refs", [])),
                source_ids=(ref,),
                label=label,
            )
        )
    return merge(detections), excluded
