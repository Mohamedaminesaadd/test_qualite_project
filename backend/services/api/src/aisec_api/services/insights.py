"""Read models for the user interface: dashboard, seven-agent workflow, analysis, raw export.

Everything here is read from PostgreSQL. Results of simulated scans (the mock-library demo
target) are always labelled ``simulated``; they are never mixed into real counts.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime
from functools import cache
from importlib import resources
from typing import Any

import yaml
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from aisec_api.db.models import (
    AgentExecution,
    ApiEndpoint,
    ApiSpecification,
    AuditLog,
    Evidence,
    ScanStatus,
    SecurityScan,
    SecurityTestResult,
    Target,
    TestScenario,
    Vulnerability,
    ZapAlert,
    ZapScanRun,
)
from aisec_api.services.errors import NotFound

# The seven agents, in workflow order, with the workflow stage each one performs.
AGENTS: tuple[tuple[str, str, str, int], ...] = (
    ("recon", "API Reconnaissance Agent", "reconnaissance", 1),
    ("security_analyst", "Security Analyst Agent", "risk_analysis", 2),
    ("test_designer", "Test Scenario Generator Agent", "test_design", 3),
    ("payload_validator", "Payload Validator Agent", "payload_validation", 4),
    ("executor", "Security Test Executor Agent", "test_execution", 6),
    ("result_analyzer", "Result Analyzer Agent", "result_analysis", 7),
    ("report_generator", "Report Generator Agent", "report_generation", 8),
)


@cache
def agent_personas() -> dict[str, dict[str, str]]:
    raw = resources.files("aisec_worker.agents").joinpath("config/agents.yaml").read_text("utf-8")
    data = yaml.safe_load(raw)
    return {
        k: {"role": " ".join(v["role"].split()), "goal": " ".join(v["goal"].split())}
        for k, v in data.items()
    }


def agent_catalog() -> list[dict[str, Any]]:
    personas = agent_personas()
    return [
        {"key": key, "title": title, "stage": stage, "step": step, **personas.get(key, {})}
        for key, title, stage, step in AGENTS
    ]


def merge_outputs(runs: Sequence[AgentExecution]) -> tuple[dict[str, Any] | None, int]:
    """Combine the validated outputs of an agent's batches (one run per unit of work).

    The last output per unit wins (a retried batch is not counted twice); list fields
    (endpoints, risks, test cases, verdicts, findings) are concatenated, other fields come
    from the last batch. Returns the merged output and the number of units it covers.
    """
    per_unit: dict[str, dict[str, Any]] = {}
    for r in runs:
        if r.output:
            per_unit[r.unit or f"run-{r.id}"] = r.output
    outputs = list(per_unit.values())
    if len(outputs) <= 1:
        return (outputs[0] if outputs else None), len(outputs)
    merged = dict(outputs[-1])
    for key in {k for o in outputs for k in o}:
        values = [o[key] for o in outputs if key in o]
        if all(isinstance(v, list) for v in values):
            merged[key] = [item for v in values for item in v]
    return merged, len(outputs)


def summarize_output(agent_key: str, output: dict[str, Any] | None, units: int = 1) -> str | None:
    """One-line, human-readable summary of an agent's validated output."""
    text = _summary_text(agent_key, output)
    if text and units > 1 and agent_key != "report_generator":
        text += f" across {units} batches"
    return text


def _summary_text(agent_key: str, output: dict[str, Any] | None) -> str | None:
    if not output:
        return None
    if agent_key == "recon":
        eps = output.get("endpoints", [])
        auth = sum(1 for e in eps if e.get("auth_required"))
        return f"{len(eps)} endpoints inventoried ({auth} require authentication)"
    if agent_key == "security_analyst":
        risks = output.get("risks", [])
        cats = sorted({str(r.get("category", ""))[:9] for r in risks})
        return f"{len(risks)} risks identified ({', '.join(cats) or 'none'})"
    if agent_key == "test_designer":
        tests = output.get("test_cases", [])
        return f"{len(tests)} test scenarios designed"
    if agent_key == "payload_validator":
        verdicts = output.get("verdicts", [])
        counts = {
            v: sum(1 for x in verdicts if x.get("verdict") == v)
            for v in ("approve", "reject", "needs_human_review")
        }
        return (
            f"{counts['approve']} approved, {counts['reject']} rejected, "
            f"{counts['needs_human_review']} for human review"
        )
    if agent_key == "executor":
        return (
            f"{output.get('tests_executed', 0)} tests executed, "
            f"{output.get('tests_failed', 0)} failed "
            f"(stop: {output.get('stop_reason', '?')})"
        )
    if agent_key == "result_analyzer":
        findings = output.get("findings", [])
        confirmed = sum(1 for f in findings if f.get("classification") == "confirmed")
        return f"{len(findings)} findings ({confirmed} confirmed)"
    if agent_key == "report_generator":
        summary = str(output.get("executive_summary", ""))
        return (
            (summary[:180] + "…") if len(summary) > 180 else summary or "report narrative written"
        )
    return None


async def _scan(session: AsyncSession, scan_id: str) -> SecurityScan:
    scan = await session.scalar(select(SecurityScan).where(SecurityScan.scan_id == scan_id))
    if scan is None:
        raise NotFound(f"scan {scan_id!r} not found")
    return scan


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


# -- dashboard -------------------------------------------------------------------------------


async def dashboard(session: AsyncSession) -> dict[str, Any]:
    async def count(model: Any, *where: Any) -> int:
        return int(await session.scalar(select(func.count()).select_from(model).where(*where)) or 0)

    by_status = dict(
        (s.value, n)
        for s, n in (
            await session.execute(
                select(SecurityScan.status, func.count()).group_by(SecurityScan.status)
            )
        ).all()
    )
    severity_rows = (
        await session.execute(
            select(SecurityScan.execution_mode, Vulnerability.severity, func.count())
            .join(SecurityScan, SecurityScan.id == Vulnerability.scan_pk)
            .where(Vulnerability.classification.in_(["confirmed", "potential"]))
            .group_by(SecurityScan.execution_mode, Vulnerability.severity)
        )
    ).all()
    findings: dict[str, dict[str, int]] = {"lab": {}, "simulated": {}}
    for mode, severity, n in severity_rows:
        findings.setdefault(mode, {})[severity] = n
    agent_rows = (
        await session.execute(
            select(
                AgentExecution.status,
                func.count(),
                func.coalesce(func.sum(AgentExecution.duration_s), 0.0),
            ).group_by(AgentExecution.status)
        )
    ).all()
    llm_calls = await session.scalar(
        select(func.coalesce(func.sum(AgentExecution.metrics["llm_calls"].as_integer()), 0))
    )
    recent = (
        await session.execute(
            select(SecurityScan, Target.target_id)
            .join(Target, Target.id == SecurityScan.target_pk)
            .order_by(SecurityScan.created_at.desc())
            .limit(8)
        )
    ).all()
    return {
        "targets": await count(Target),
        "specifications": await count(ApiSpecification),
        "scans": {
            "total": sum(by_status.values()),
            "by_status": {s.value: by_status.get(s.value, 0) for s in ScanStatus},
        },
        "findings_by_severity": findings,
        "agent_executions": {
            status.value: {"count": n, "total_seconds": round(float(seconds), 1)}
            for status, n, seconds in agent_rows
        },
        "llm_calls": int(llm_calls or 0),
        "zap": {"runs": await count(ZapScanRun), "alerts": await count(ZapAlert)},
        "audit_events": await count(AuditLog),
        "recent_scans": [
            {
                "scan_id": s.scan_id,
                "target_id": t,
                "status": s.status.value,
                "phase": s.phase,
                "execution_mode": s.execution_mode,
                "created_at": _iso(s.created_at),
                "created_by": s.created_by,
            }
            for s, t in recent
        ],
    }


# -- the seven-agent workflow -----------------------------------------------------------------


async def workflow(session: AsyncSession, scan_id: str) -> dict[str, Any]:
    scan = await _scan(session, scan_id)
    runs = list(
        await session.scalars(
            select(AgentExecution)
            .where(AgentExecution.scan_pk == scan.id)
            .order_by(AgentExecution.id)
        )
    )
    state = scan.state or {}
    stages = {s["stage"]: s for s in state.get("stages", [])}
    personas = agent_personas()
    terminal = scan.status in (ScanStatus.COMPLETED, ScanStatus.FAILED, ScanStatus.CANCELLED)
    agents = []
    for key, title, stage, step in AGENTS:
        mine = [r for r in runs if r.agent_key == key]
        running = [r for r in mine if r.status.value == "running"]
        last = running[-1] if running else (mine[-1] if mine else None)
        stage_record = stages.get(stage, {})
        failures = [r for r in mine if r.status.value == "failed"]
        if running:
            status = "running"
        elif stage_record.get("status") == "failed" and failures:
            status = "failed"  # e.g. too many failed batches, even if the last batch succeeded
        elif last is not None:
            status = last.status.value
        elif stage_record.get("status") == "completed":
            status = "skipped"  # e.g. executor replaced by the deterministic runner, or no units
        elif terminal or (scan.status is ScanStatus.WAITING_FOR_APPROVAL and step > 5):
            status = "not_run" if terminal else "waiting"
        else:
            status = "pending"
        agents.append(
            {
                "key": key,
                "title": title,
                "step": step,
                "stage": stage,
                "role": personas.get(key, {}).get("role"),
                "status": status,
                "runs": len(mine),
                "failed_runs": len(failures),
                "current_task": (f"{stage} / {last.unit}" if last and last.unit else stage)
                if status == "running"
                else None,
                "started_at": _iso(mine[0].started_at) if mine else stage_record.get("started_at"),
                "finished_at": _iso(last.finished_at) if last and status != "running" else None,
                "duration_s": round(sum(r.duration_s or 0 for r in mine), 1) if mine else None,
                "llm_calls": sum(int((r.metrics or {}).get("llm_calls", 0)) for r in mine),
                "tokens": {
                    "prompt": sum(int((r.metrics or {}).get("prompt_tokens", 0)) for r in mine),
                    "completion": sum(
                        int((r.metrics or {}).get("completion_tokens", 0)) for r in mine
                    ),
                },
                "models": sorted({m for r in mine for m in (r.models or [])}),
                "output_summary": summarize_output(key, *merge_outputs(mine)),
                "error": (
                    {"code": failures[-1].error_code, "message": failures[-1].error_message}
                    if failures and status != "succeeded"
                    else None
                ),
                "stage_note": stage_record.get("note"),
            }
        )
    execution = state.get("execution") or {}
    return {
        "scan_id": scan.scan_id,
        "status": scan.status.value,
        "phase": scan.phase,
        "execution_mode": scan.execution_mode,
        "simulated": scan.execution_mode == "simulated",
        "agents": agents,
        "deterministic_steps": [
            {"step": 0, "stage": "preflight", **_stage_view(stages.get("preflight"))},
            {"step": 5, "stage": "policy_gate", **_stage_view(stages.get("policy_gate"))},
            {"step": 5, "stage": "approval_request", **_stage_view(stages.get("approval_request"))},
            {
                "step": 5,
                "stage": "execution_authorization",
                **_stage_view(stages.get("execution_authorization")),
            },
        ],
        "executor_fallback": execution.get("fallback_reason"),
        "approval": {
            "status": _approval_status(scan),
            "request": scan.approval_request,
            "decision": scan.approval_decision,
            "approved_by": scan.approved_by,
        },
    }


def _stage_view(record: dict[str, Any] | None) -> dict[str, Any]:
    if not record:
        return {"status": "pending"}
    return {
        k: record.get(k)
        for k in ("status", "started_at", "finished_at", "duration_s", "note", "error_code")
    }


def _approval_status(scan: SecurityScan) -> str:
    if scan.approval_decision:
        return str(scan.approval_decision.get("decision", "decided"))
    if scan.status is ScanStatus.WAITING_FOR_APPROVAL:
        return "awaiting_human_approval"
    if scan.approval_request:
        return "requested"
    return "not_requested"


# -- security analysis and discovery ----------------------------------------------------------


async def analysis(session: AsyncSession, scan_id: str) -> dict[str, Any]:
    scan = await _scan(session, scan_id)
    state = scan.state or {}
    scenarios = list(
        await session.scalars(
            select(TestScenario).where(TestScenario.scan_pk == scan.id).order_by(TestScenario.ref)
        )
    )
    policy = {d["test_ref"]: d for d in ((state.get("policy_gate") or {}).get("decisions", []))}
    return {
        "scan_id": scan.scan_id,
        "simulated": scan.execution_mode == "simulated",
        "inventory": (state.get("inventory") or {}).get("endpoints", []),
        "observations": (state.get("inventory") or {}).get("observations", []),
        "risks": (state.get("risk_assessment") or {}).get("risks", []),
        "risk_summaries": (state.get("risk_assessment") or {}).get("summaries", []),
        "scenarios": [
            {
                "ref": s.ref,
                "endpoint_ref": s.endpoint_ref,
                "category": s.category,
                "technique_id": s.technique_id,
                "auth_profile": s.auth_profile,
                "priority": s.priority,
                "mutations": s.mutations,
                "detectors": s.detectors,
                "expected_secure_behavior": s.expected_secure_behavior,
                "rationale": s.rationale,
                "validation_status": s.validation_status,
                "rule_ids": s.rule_ids,
                "executable": s.executable,
                "policy_allowed": policy.get(s.ref, {}).get("allowed"),
            }
            for s in scenarios
        ],
    }


async def specification(session: AsyncSession, spec_id: int) -> dict[str, Any]:
    spec = await session.get(ApiSpecification, spec_id)
    if spec is None:
        raise NotFound(f"specification {spec_id} not found")
    target = await session.get(Target, spec.target_pk)
    endpoints = list(
        await session.scalars(
            select(ApiEndpoint)
            .where(ApiEndpoint.specification_id == spec.id)
            .order_by(ApiEndpoint.id)
        )
    )
    return {
        "id": spec.id,
        "target_id": target.target_id if target else None,
        "name": spec.name,
        "title": spec.title,
        "api_version": spec.api_version,
        "openapi_version": spec.openapi_version,
        "sha256": spec.sha256,
        "operation_count": spec.operation_count,
        "warnings": spec.warnings,
        "imported_by": spec.imported_by,
        "imported_at": _iso(spec.imported_at),
        "endpoints": [
            {
                "ref": e.ref,
                "method": e.method,
                "path": e.path,
                "operation_id": e.operation_id,
                "summary": e.summary,
                "tags": e.tags,
                "auth_required": e.auth_required,
                "parameters": e.parameters,
                "request_fields": e.request_fields,
            }
            for e in endpoints
        ],
    }


# -- raw export (evaluation input) -------------------------------------------------------------


async def export(session: AsyncSession, scan_id: str) -> dict[str, Any]:
    """Everything persisted about one scan, in the shape the evaluation framework reads."""
    scan = await _scan(session, scan_id)
    target = await session.get(Target, scan.target_pk)
    state = scan.state or {}
    endpoints = list(
        await session.scalars(
            select(ApiEndpoint).where(ApiEndpoint.specification_id == scan.specification_id)
        )
    )
    inventory = {e["ref"]: e for e in (state.get("inventory") or {}).get("endpoints", [])}

    def rows(model: Any) -> Any:
        return session.scalars(select(model).where(model.scan_pk == scan.id).order_by(model.id))

    agents = list(await rows(AgentExecution))
    return {
        "scan": {
            "scan_id": scan.scan_id,
            "target_id": target.target_id if target else None,
            "status": scan.status.value,
            "phase": scan.phase,
            "execution_mode": scan.execution_mode,
            "simulated": scan.execution_mode == "simulated",
            "options": scan.options,
            "created_by": scan.created_by,
            "created_at": _iso(scan.created_at),
            "started_at": _iso(scan.started_at),
            "finished_at": _iso(scan.finished_at),
            "error_code": scan.error_code,
            "approved_by": scan.approved_by,
            "decided_at": _iso(scan.decided_at),
            "plan_sha256": scan.plan_sha256,
        },
        "stages": state.get("stages", []),
        # endpoints as the scan saw them: inventory refs mapped onto the specification
        "endpoints": [
            {"ref": ref, "method": e.get("method"), "path": e.get("path")}
            for ref, e in inventory.items()
        ]
        or [{"ref": e.ref, "method": e.method, "path": e.path} for e in endpoints],
        "agents": [
            {
                "id": a.id,
                "agent_key": a.agent_key,
                "stage": a.stage,
                "unit": a.unit,
                "status": a.status.value,
                "started_at": _iso(a.started_at),
                "finished_at": _iso(a.finished_at),
                "duration_s": a.duration_s,
                "models": a.models,
                "metrics": a.metrics,
                "error_code": a.error_code,
            }
            for a in agents
        ],
        "scenarios": [
            {
                "ref": s.ref,
                "endpoint_ref": s.endpoint_ref,
                "category": s.category,
                "technique_id": s.technique_id,
                "auth_profile": s.auth_profile,
                "mutations": s.mutations,
                "validation_status": s.validation_status,
                "executable": s.executable,
                "priority": s.priority,
            }
            for s in await rows(TestScenario)
        ],
        "test_results": [
            {
                "test_ref": r.test_ref,
                "endpoint_ref": r.endpoint_ref,
                "status_code": r.status_code,
                "latency_ms": r.latency_ms,
                "signals": r.signals,
                "simulated": r.simulated,
            }
            for r in await rows(SecurityTestResult)
        ],
        "evidence": [
            {
                "ref": e.ref,
                "kind": e.kind,
                "test_ref": e.test_ref,
                "endpoint_ref": e.endpoint_ref,
                "status_code": e.status_code,
                "response_excerpt": e.response_excerpt,
                "response_headers": e.response_headers,
                "signals": e.signals,
            }
            for e in await rows(Evidence)
        ],
        "vulnerabilities": [
            {
                "ref": v.ref,
                "endpoint_ref": v.endpoint_ref,
                "method": v.method,
                "path": v.path,
                "category": v.category,
                "title": v.title,
                "classification": v.classification,
                "severity": v.severity,
                "cvss_vector": v.cvss_vector,
                "cvss_score": v.cvss_score,
                "strongest_signal": v.strongest_signal,
                "test_refs": v.test_refs,
                "evidence_refs": v.evidence_refs,
                "reasoning": v.reasoning,
                "remediation": v.remediation,
            }
            for v in await rows(Vulnerability)
        ],
        "report_metrics": ((state.get("report") or {}).get("metrics")),
    }
