"""AI multi-agent system vs OWASP ZAP, against a target's ground truth (docs/EVALUATION.md).

Computed on demand from persisted results only: the stored ZAP run (alerts and observed
requests) and the stored scan (findings, executed tests). Nothing is estimated. A system
without results is reported as not available, never as zeros. Simulated scans are labelled
``simulated`` and must not be read as experimental results.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.concurrency import run_in_threadpool

from aisec_api.db.models import ScanStatus, SecurityScan, Target, ZapAlert, ZapScanRun
from aisec_api.services import insights
from aisec_api.services.errors import NotFound, Unprocessable
from aisec_worker.evaluation.coverage import ai_coverage, zap_coverage
from aisec_worker.evaluation.ground_truth import (
    GroundTruth,
    check_against_spec,
    load_ground_truth,
    verified_units,
)
from aisec_worker.evaluation.matching import Evaluation, evaluate
from aisec_worker.evaluation.metrics import scores
from aisec_worker.evaluation.normalize import from_ai, from_zap
from aisec_worker.openapi import parse_openapi

SIMULATED_NOTICE = (
    "SIMULATED: produced by the mock lab without contacting any system. Not an experimental result."
)


def ground_truth_path(evaluation_dir: Path | None, target_id: str) -> Path | None:
    if evaluation_dir is None:
        return None
    path = evaluation_dir / "ground-truth" / f"{target_id}.yaml"
    return path if path.is_file() else None


def _load(
    evaluation_dir: Path, path: Path
) -> tuple[GroundTruth, str, list[tuple[str, str]], dict[str, Any]]:
    gt, sha = load_ground_truth(path)
    spec_path = evaluation_dir.parent / gt.specification
    digest = parse_openapi(spec_path.read_bytes())
    problems = check_against_spec(gt, digest)
    if problems:
        raise Unprocessable("ground truth does not match its specification: " + "; ".join(problems))
    verified = verified_units(path, gt)
    return gt, sha, [(op.method, op.path) for op in digest.operations], verified


def _units(gt: GroundTruth, verified: dict[str, Any]) -> list[dict[str, Any]]:
    out = []
    for unit in (*gt.vulnerabilities, *gt.negative_controls):
        record = verified.get(unit.id)
        out.append(
            {
                "id": unit.id,
                "kind": "vulnerability" if unit in gt.vulnerabilities else "negative_control",
                "title": unit.title,
                "category": unit.category,
                "method": unit.method,
                "endpoint": unit.endpoint,
                "parameter": unit.parameter,
                "verification_kind": unit.verification.kind,
                "verified": bool(record and record.status == "verified"),
                "verification_status": record.status if record else "not_verified",
                "checked_at": record.checked_at.isoformat() if record else None,
            }
        )
    return out


async def ground_truth(evaluation_dir: Path | None, target_id: str) -> dict[str, Any]:
    path = ground_truth_path(evaluation_dir, target_id)
    if path is None or evaluation_dir is None:
        raise NotFound(f"no ground truth for target {target_id!r}")
    gt, sha, _ops, verified = await run_in_threadpool(_load, evaluation_dir, path)
    return {
        "id": gt.id,
        "version": gt.version,
        "target_id": gt.target_id,
        "completeness": gt.completeness,
        "sha256": sha,
        "sources": list(gt.sources),
        "units": _units(gt, verified),
    }


def _system(
    ev: Evaluation, *, duration_s: float | None, provenance: str, **extra: Any
) -> dict[str, Any]:
    return {
        "available": True,
        "provenance": provenance,
        "confusion": ev.confusion.model_dump(),
        "scores": scores(ev.confusion),
        "per_category": {k: {**v.model_dump(), **scores(v)} for k, v in ev.per_category.items()},
        "units": [u.model_dump() for u in ev.units],
        "detections": [
            {**o.detection.model_dump(), "outcome": o.outcome, "unit_id": o.unit_id}
            for o in ev.detections
        ],
        "duration_s": duration_s,
        **extra,
    }


async def evaluate_target(
    session: AsyncSession,
    evaluation_dir: Path | None,
    target_id: str,
    *,
    scan_id: str | None = None,
    zap_run_id: str | None = None,
    level: str = "endpoint",
    verified_only: bool = False,
) -> dict[str, Any]:
    target = await session.scalar(select(Target).where(Target.target_id == target_id))
    if target is None:
        raise NotFound(f"target {target_id!r} is not registered")
    path = ground_truth_path(evaluation_dir, target_id)
    if path is None or evaluation_dir is None:
        return {
            "available": False,
            "target_id": target_id,
            "reason": "no ground truth for this target (simulated targets have none by design)",
        }
    gt, sha, operations, verified = await run_in_threadpool(_load, evaluation_dir, path)
    gate = set(verified) if verified_only else None
    systems: dict[str, Any] = {}

    # -- OWASP ZAP: one stored run (latest by default) ------------------------------------------
    run_query = select(ZapScanRun).where(ZapScanRun.target_pk == target.id)
    run_query = run_query.where(ZapScanRun.run_id == zap_run_id) if zap_run_id else run_query
    run = await session.scalar(run_query.order_by(ZapScanRun.started_at.desc()).limit(1))
    if run is None:
        systems["zap"] = {"available": False, "reason": "no ZAP run stored for this target"}
    else:
        alerts = [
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
                    "evidence_snippet",
                    "occurrences",
                )
            }
            for a in await session.scalars(select(ZapAlert).where(ZapAlert.run_pk == run.id))
        ]
        detections, excluded = from_zap(alerts, operations=operations)
        coverage = zap_coverage(
            run.report,
            operations=operations,
            mode=run.kind if run.kind in ("passive", "active") else "passive",
        )
        ev = evaluate(gt, detections, coverage, level=level, verified=gate)  # type: ignore[arg-type]
        systems["zap"] = _system(
            ev,
            duration_s=round((run.finished_at - run.started_at).total_seconds(), 2),
            provenance="lab",
            run_id=run.run_id,
            mode=run.kind,
            raw_alerts=len(alerts),
            excluded=[e.model_dump() for e in excluded],
            coverage=coverage.model_dump(),
        )

    # -- AI multi-agent system: one completed scan -----------------------------------------------
    if scan_id is None:
        systems["ai"] = {"available": False, "reason": "select a completed scan of this target"}
    else:
        scan = await session.scalar(select(SecurityScan).where(SecurityScan.scan_id == scan_id))
        if scan is None or scan.target_pk != target.id:
            raise NotFound(f"scan {scan_id!r} is not a scan of {target_id}")
        if scan.status is not ScanStatus.COMPLETED:
            systems["ai"] = {
                "available": False,
                "reason": f"scan is {scan.status.value}, not COMPLETED",
            }
        else:
            data = await insights.export(session, scan_id)
            detections, excluded = from_ai(data)
            coverage = ai_coverage(data)
            ev = evaluate(gt, detections, coverage, level=level, verified=gate)  # type: ignore[arg-type]
            stages = data.get("stages", [])
            agents = data.get("agents", [])
            systems["ai"] = _system(
                ev,
                duration_s=round(sum(float(s.get("duration_s") or 0) for s in stages), 2),
                provenance="simulated" if scan.execution_mode == "simulated" else "lab",
                notice=SIMULATED_NOTICE if scan.execution_mode == "simulated" else None,
                scan_id=scan_id,
                excluded=[e.model_dump() for e in excluded],
                coverage=coverage.model_dump(),
                llm_calls=sum(int((a.get("metrics") or {}).get("llm_calls", 0)) for a in agents),
                agent_seconds=round(sum(float(a.get("duration_s") or 0) for a in agents), 2),
            )

    distribution: dict[str, dict[str, Any]] = {}
    for v in gt.vulnerabilities:
        row = distribution.setdefault(v.category, {"ground_truth": 0})
        row["ground_truth"] += 1
        for name, system in systems.items():
            if system.get("available"):
                outcome = next(u["outcome"] for u in system["units"] if u["unit_id"] == v.id)
                row[f"{name}_detected"] = row.get(f"{name}_detected", 0) + (outcome == "TP")
    return {
        "available": True,
        "target_id": target_id,
        "level": level,
        "verified_only": verified_only,
        "ground_truth": {
            "id": gt.id,
            "version": gt.version,
            "completeness": gt.completeness,
            "sha256": sha,
            "units": _units(gt, verified),
        },
        "systems": systems,
        "distribution": distribution,
    }
