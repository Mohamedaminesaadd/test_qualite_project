"""ComparisonResult: the AI workflow's findings next to OWASP ZAP's alerts for the same target.

Deterministic and explainable. A ZAP alert is mapped to an OWASP API Top 10 category from
its CWE (injection is filed under API8, as in the safe testing catalogue). A finding and an
alert *match* when they share the category and the alert's concrete path fits the finding's
endpoint path template. The result lists matched pairs, AI-only findings and ZAP-only
alerts, plus the agreement on the endpoints the scan actually tested.
"""

from __future__ import annotations

import re
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from aisec_api.db.models import ComparisonResult, SecurityScan, Vulnerability, ZapAlert

# CWE -> OWASP API Security Top 10 (2023) code.
CWE_CATEGORY: dict[int, str] = {
    **dict.fromkeys((639, 284, 285, 566), "API1:2023"),
    **dict.fromkeys((287, 306, 307, 384, 521, 613, 798, 345), "API2:2023"),
    **dict.fromkeys((200, 201, 213, 359, 915), "API3:2023"),
    **dict.fromkeys((400, 770, 799), "API4:2023"),
    **dict.fromkeys((269, 862, 863), "API5:2023"),
    **dict.fromkeys((918,), "API7:2023"),
    **dict.fromkeys(
        (
            16,
            22,
            78,
            79,
            89,
            94,
            209,
            264,
            319,
            346,
            497,
            525,
            548,
            565,
            615,
            693,
            942,
            943,
            1004,
            1021,
            1275,
        ),
        "API8:2023",
    ),
    **dict.fromkeys((1059,), "API9:2023"),
}
REPORTED = {"confirmed", "potential"}


def _template(path: str) -> re.Pattern[str]:
    parts = re.split(r"(\{[^{}]+\})", path.rstrip("/") or "/")
    return re.compile(
        "^" + "".join("[^/]+" if p.startswith("{") else re.escape(p) for p in parts) + "/?$"
    )


def category_of(alert: ZapAlert) -> str | None:
    return CWE_CATEGORY.get(alert.cwe_id or 0)


def compare_scan(session: Session, scan: SecurityScan) -> ComparisonResult:
    findings = list(
        session.scalars(
            select(Vulnerability)
            .where(Vulnerability.scan_pk == scan.id)
            .order_by(Vulnerability.ref)
        )
    )
    findings = [f for f in findings if f.classification in REPORTED]
    raw_alerts = session.scalars(
        select(ZapAlert).where(ZapAlert.target_pk == scan.target_pk).order_by(ZapAlert.id.desc())
    )
    alerts: dict[tuple[int, str, str], ZapAlert] = {}
    for alert in raw_alerts:  # newest first: keep the latest observation per (plugin, method, path)
        alerts.setdefault((alert.plugin_id, alert.method, alert.path), alert)

    scanned_templates = {f.path for f in findings}
    if scan.state and scan.state.get("inventory"):
        scanned_templates |= {e["path"] for e in scan.state["inventory"].get("endpoints", [])}
    scanned = [_template(p) for p in scanned_templates]

    matched: list[dict[str, Any]] = []
    matched_alerts: set[tuple[int, str, str]] = set()
    ai_only: list[dict[str, Any]] = []
    for finding in findings:
        rx = _template(finding.path)
        hits = [
            key
            for key, alert in alerts.items()
            if category_of(alert) == finding.category and rx.match(alert.path)
        ]
        if hits:
            matched_alerts.update(hits)
            matched.append(
                {
                    "finding_ref": finding.ref,
                    "category": finding.category,
                    "path": finding.path,
                    "zap_alerts": sorted({alerts[k].name for k in hits}),
                }
            )
        else:
            ai_only.append(
                {
                    "finding_ref": finding.ref,
                    "category": finding.category,
                    "path": finding.path,
                    "title": finding.title,
                    "severity": finding.severity,
                }
            )
    zap_only = [
        {
            "name": a.name,
            "risk": a.risk,
            "path": a.path,
            "method": a.method,
            "category": category_of(a),
            "on_scanned_endpoint": any(rx.match(a.path) for rx in scanned),
        }
        for key, a in alerts.items()
        if key not in matched_alerts
    ]
    on_scanned = sum(1 for z in zap_only if z["on_scanned_endpoint"]) + len(matched_alerts)
    union = len(findings) + on_scanned - len(matched)
    summary = {
        "ai_findings": len(findings),
        "zap_alerts": len(alerts),
        "zap_alerts_on_scanned_endpoints": on_scanned,
        "matched_findings": len(matched),
        "ai_only": len(ai_only),
        "zap_only": len(zap_only),
        "agreement": round(len(matched) / union, 3) if union else None,
        "note": None if alerts else "no ZAP alerts recorded for this target",
    }
    existing = session.scalar(select(ComparisonResult).where(ComparisonResult.scan_pk == scan.id))
    if existing is not None:
        session.delete(existing)
        session.flush()
    result = ComparisonResult(
        scan_pk=scan.id,
        ai_findings=len(findings),
        zap_alerts=len(alerts),
        matched=matched,
        ai_only=ai_only,
        zap_only=zap_only[:500],
        summary=summary,
    )
    session.add(result)
    session.flush()
    return result
