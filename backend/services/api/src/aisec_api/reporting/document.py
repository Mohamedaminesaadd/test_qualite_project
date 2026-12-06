"""The report document of a scan (JSON), from persisted data only.

Sections: executive summary, target information, agent workflow, security findings,
evidence, OWASP ZAP results, comparative evaluation, recommendations. A scan that has not
completed still gets a document that says so; nothing is filled in. Simulated scans carry a
provenance notice on the document and on every section that contains results.
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from aisec_api.db.models import (
    ComparisonResult,
    SecurityReport,
    SecurityScan,
    Target,
    ZapAlert,
    ZapScanRun,
)
from aisec_api.services import evaluation, insights
from aisec_api.services.errors import NotFound

REPORT_VERSION = 1


async def build(
    session: AsyncSession, scan_id: str, *, evaluation_dir: Path | None
) -> dict[str, Any]:
    scan = await session.scalar(select(SecurityScan).where(SecurityScan.scan_id == scan_id))
    if scan is None:
        raise NotFound(f"scan {scan_id!r} not found")
    target = await session.get(Target, scan.target_pk)
    assert target is not None
    data = await insights.export(session, scan_id)
    flow = await insights.workflow(session, scan_id)
    stored = await session.scalar(select(SecurityReport).where(SecurityReport.scan_pk == scan.id))
    comparison_row = await session.scalar(
        select(ComparisonResult).where(ComparisonResult.scan_pk == scan.id)
    )
    simulated = scan.execution_mode == "simulated"
    narrative = (stored.narrative if stored else {}) or {}
    metrics = (stored.metrics if stored else None) or data.get("report_metrics")

    evidence_by_ref = {e["ref"]: e for e in data["evidence"]}
    findings = [
        {**v, "evidence": [evidence_by_ref[r] for r in v["evidence_refs"] if r in evidence_by_ref]}
        for v in data["vulnerabilities"]
    ]
    reported = [f for f in findings if f["classification"] in ("confirmed", "potential")]
    used_refs = {r for f in findings for r in f["evidence_refs"]}

    zap = await _zap(session, target)
    comparative: dict[str, Any]
    try:
        comparative = await evaluation.evaluate_target(
            session,
            evaluation_dir,
            target.target_id,
            scan_id=scan_id if scan.status.value == "COMPLETED" else None,
        )
    except Exception as exc:
        comparative = {"available": False, "reason": str(exc)[:300]}
    if comparison_row is not None:
        comparative["scan_comparison"] = {
            "ai_findings": comparison_row.ai_findings,
            "zap_alerts": comparison_row.zap_alerts,
            "matched": comparison_row.matched,
            "ai_only": comparison_row.ai_only,
            "summary": comparison_row.summary,
        }

    return {
        "report_version": REPORT_VERSION,
        "generated_at": datetime.now(UTC).isoformat(),
        "scan_id": scan.scan_id,
        "provenance": {
            "execution_mode": scan.execution_mode,
            "simulated": simulated,
            "notice": evaluation.SIMULATED_NOTICE
            if simulated
            else "Lab execution: results come from requests to the isolated laboratory target.",
            "scan_status": scan.status.value,
            "completed": scan.status.value == "COMPLETED",
        },
        "executive_summary": {
            "text": narrative.get("executive_summary")
            or _fallback_summary(scan.status.value, reported, flow),
            "from_report_agent": bool(narrative.get("executive_summary")),
            "metrics": metrics,
            "findings_by_severity": _count(reported, "severity"),
            "findings_by_category": _count(reported, "category"),
        },
        "target": {
            "target_id": target.target_id,
            "name": target.name,
            "environment": target.environment,
            "base_url": target.base_url,
            "source": target.source,
            "execution_mode": target.execution_mode,
            "authorization": {
                "authorization_id": target.authorization_id,
                "authorized_by": target.authorized_by,
                "valid_from": target.authorized_from.isoformat(),
                "valid_until": target.authorized_until.isoformat(),
                "allowed_categories": target.allowed_categories,
            },
            "scope": {
                k: target.registration.get(k)
                for k in (
                    "allowed_hosts",
                    "allowed_ports",
                    "path_prefixes",
                    "excluded_paths",
                    "allowed_methods",
                )
            },
            "specification_id": scan.specification_id,
            "endpoints": data["endpoints"],
        },
        "agent_workflow": {
            "status": flow["status"],
            "phase": flow["phase"],
            "agents": flow["agents"],
            "deterministic_steps": flow["deterministic_steps"],
            "approval": flow["approval"],
            "executor_fallback": flow["executor_fallback"],
            "stages": data["stages"],
        },
        "security_findings": findings,
        "evidence": [e for e in data["evidence"] if e["ref"] in used_refs],
        "zap_results": zap,
        "comparative_evaluation": comparative,
        "recommendations": _recommendations(narrative, reported),
    }


async def _zap(session: AsyncSession, target: Target) -> dict[str, Any]:
    run = await session.scalar(
        select(ZapScanRun)
        .where(ZapScanRun.target_pk == target.id)
        .order_by(ZapScanRun.started_at.desc())
        .limit(1)
    )
    if run is None:
        return {"available": False, "reason": "no ZAP run recorded for this target"}
    alerts = list(
        await session.scalars(
            select(ZapAlert).where(ZapAlert.run_pk == run.id).order_by(ZapAlert.alert_ref)
        )
    )
    return {
        "available": True,
        "run_id": run.run_id,
        "mode": run.kind,
        "started_at": run.started_at.isoformat(),
        "finished_at": run.finished_at.isoformat(),
        "requests": {
            "requested": run.requested,
            "sent": run.sent,
            "refused": run.refused,
            "failed": run.failed,
        },
        "alerts": [
            {
                c: getattr(a, c)
                for c in (
                    "alert_ref",
                    "plugin_id",
                    "name",
                    "risk",
                    "confidence",
                    "cwe_id",
                    "method",
                    "path",
                    "param",
                    "occurrences",
                    "description",
                    "solution",
                )
            }
            for a in alerts
        ],
        "by_risk": _count([{"risk": a.risk} for a in alerts], "risk"),
    }


def _count(items: list[dict[str, Any]], key: str) -> dict[str, int]:
    out: dict[str, int] = {}
    for item in items:
        out[str(item.get(key))] = out.get(str(item.get(key)), 0) + 1
    return out


def _fallback_summary(status: str, findings: list[dict[str, Any]], flow: dict[str, Any]) -> str:
    done = [a["title"] for a in flow["agents"] if a["status"] == "succeeded"]
    return (
        f"The scan is {status}. No report narrative was produced by the Report Generator Agent. "
        f"Agents that completed: {', '.join(done) or 'none'}. Reported findings: {len(findings)}."
    )


def _recommendations(
    narrative: dict[str, Any], findings: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    out = [
        {
            "source": "report_agent",
            "priority": item.get("horizon"),
            "action": item.get("action"),
            "finding_refs": item.get("finding_refs", []),
        }
        for item in narrative.get("remediation_roadmap", []) or []
    ]
    for f in findings:
        out.append(
            {
                "source": "finding",
                "priority": f["severity"],
                "action": f["remediation"],
                "finding_refs": [f["ref"]],
            }
        )
    return out
