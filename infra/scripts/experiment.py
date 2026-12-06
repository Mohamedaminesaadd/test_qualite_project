#!/usr/bin/env python3
"""Record a reproducible AI-vs-ZAP experiment and recompute it offline (docs/EVALUATION.md).

record     Saves everything one comparison depends on under evaluation/experiments/<id>/:
           the ground truth and its specification, the verification records, the raw
           stored ZAP run (alerts + observed requests), the raw export of the AI scan, the
           evaluation the backend computed, and a manifest with SHA-256 of every file. It then
           recomputes the evaluation offline from those files and checks it is identical.
recompute  Recomputes a recorded experiment from its saved raw files only (no API, no
           database, no network) with the same deterministic code, and compares the result
           with the recorded one. Exit 1 on any difference.

Nothing here runs a scan, approves anything or produces results: it only saves and
re-derives results that already exist. Simulated scans are recorded with provenance
"simulated" and are not experimental results.

Usage:
  python infra/scripts/experiment.py record --target library-lab [--scan-id S] [--zap-run-id R]
         [--level endpoint|parameter] [--verified-only] [--note TEXT]
  python infra/scripts/experiment.py recompute evaluation/experiments/<id>
Token: $AISEC_TOKEN or infra/secrets/api_token.txt (never written to disk or printed).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from aisec_worker.evaluation.coverage import ai_coverage, zap_coverage
from aisec_worker.evaluation.ground_truth import (
    check_against_spec,
    load_ground_truth,
    verification_dir,
    verified_units,
)
from aisec_worker.evaluation.matching import evaluate
from aisec_worker.evaluation.metrics import scores
from aisec_worker.evaluation.normalize import from_ai, from_zap
from aisec_worker.openapi import parse_openapi

REPO = Path(__file__).resolve().parents[2]
EXPERIMENTS = REPO / "evaluation" / "experiments"
ALERT_FIELDS = (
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
COMPARED = ("confusion", "scores", "duration_s")


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def dump(path: Path, data: Any) -> None:
    path.write_text(json.dumps(data, indent=2, sort_keys=True, default=str) + "\n")


class Api:
    def __init__(self, base: str, token: str) -> None:
        if not base.startswith(("http://", "https://")):
            raise SystemExit(f"--base-url must be http(s): {base!r}")
        self.base, self._token = base.rstrip("/"), token

    def get(self, path: str) -> Any:
        url = self.base + path  # scheme checked in __init__
        req = urllib.request.Request(  # noqa: S310
            url,
            headers={
                "Accept": "application/json",
                "Authorization": f"Bearer {self._token}",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=300) as r:  # noqa: S310
                return json.loads(r.read())
        except urllib.error.HTTPError as e:
            raise SystemExit(f"GET {path}: HTTP {e.code} {e.read()[:300]!r}") from e


# -- offline evaluation from saved files --------------------------------------------------------
def compute(folder: Path) -> dict[str, Any]:
    """The evaluation of a recorded experiment, from its files only."""
    manifest = json.loads((folder / "manifest.json").read_text())
    params = manifest["parameters"]
    gt_path = folder / "ground-truth.yaml"
    gt, gt_sha = load_ground_truth(gt_path)
    digest = parse_openapi((folder / "specification.yaml").read_bytes())
    problems = check_against_spec(gt, digest)
    if problems:
        raise SystemExit(
            "ground truth does not match its specification: " + "; ".join(problems)
        )
    operations = [(op.method, op.path) for op in digest.operations]
    verified = verified_units(gt_path, gt)
    gate = set(verified) if params["verified_only"] else None
    level = params["level"]
    systems: dict[str, Any] = {}

    zap_file = folder / "zap-run.json"
    if zap_file.is_file():
        run = json.loads(zap_file.read_text())
        alerts = [{k: a.get(k) for k in ALERT_FIELDS} for a in run["alerts"]]
        detections, _ = from_zap(alerts, operations=operations)
        mode = run["kind"] if run["kind"] in ("passive", "active") else "passive"
        coverage = zap_coverage(
            {"observations": run["observations"]}, operations=operations, mode=mode
        )
        ev = evaluate(gt, detections, coverage, level=level, verified=gate)
        systems["zap"] = {
            "confusion": ev.confusion.model_dump(),
            "scores": scores(ev.confusion),
            "duration_s": run["duration_s"],
            "units": {u.unit_id: u.outcome for u in ev.units},
        }

    ai_file = folder / "ai-scan-export.json"
    if ai_file.is_file():
        data = json.loads(ai_file.read_text())
        detections, _ = from_ai(data)
        ev = evaluate(gt, detections, ai_coverage(data), level=level, verified=gate)
        systems["ai"] = {
            "confusion": ev.confusion.model_dump(),
            "scores": scores(ev.confusion),
            "duration_s": round(
                sum(float(s.get("duration_s") or 0) for s in data.get("stages", [])), 2
            ),
            "units": {u.unit_id: u.outcome for u in ev.units},
        }
    return {"ground_truth_sha256": gt_sha, "systems": systems}


def recorded(folder: Path) -> dict[str, Any]:
    ev = json.loads((folder / "evaluation.json").read_text())
    systems = {}
    for name, system in ev["systems"].items():
        if system.get("available"):
            systems[name] = {k: system.get(k) for k in COMPARED} | {
                "units": {u["unit_id"]: u["outcome"] for u in system["units"]}
            }
    return {"ground_truth_sha256": ev["ground_truth"]["sha256"], "systems": systems}


def differences(a: dict[str, Any], b: dict[str, Any], prefix: str = "") -> list[str]:
    out = []
    for key in sorted(set(a) | set(b)):
        x, y = a.get(key), b.get(key)
        if isinstance(x, dict) and isinstance(y, dict):
            out += differences(x, y, f"{prefix}{key}.")
        elif x != y:
            out.append(f"{prefix}{key}: recorded={y!r} recomputed={x!r}")
    return out


def cmd_recompute(folder: Path) -> int:
    folder = folder.resolve()
    manifest = json.loads((folder / "manifest.json").read_text())
    tampered = [n for n, h in manifest["files"].items() if sha256(folder / n) != h]
    if tampered:
        print(f"files changed since recording: {tampered}")
        return 1
    diff = differences(compute(folder), recorded(folder))
    report = {
        "recomputed_at": datetime.now(UTC).isoformat(),
        "experiment": manifest["experiment_id"],
        "identical": not diff,
        "differences": diff,
    }
    dump(folder / "recompute.json", report)
    if diff:
        print("NOT reproduced:\n  " + "\n  ".join(diff))
        return 1
    print(
        f"reproduced: {manifest['experiment_id']} recomputed offline, identical to the recorded evaluation"
    )
    return 0


# -- recording -----------------------------------------------------------------------------------
def cmd_record(args: argparse.Namespace) -> int:
    token = (
        os.environ.get("AISEC_TOKEN")
        or (REPO / "infra" / "secrets" / "api_token.txt").read_text().strip()
    )
    api = Api(args.base_url, token)
    target = args.target
    gt_src = REPO / "evaluation" / "ground-truth" / f"{target}.yaml"
    if not gt_src.is_file():
        raise SystemExit(f"no ground truth for {target}")
    gt, gt_sha = load_ground_truth(gt_src)

    runs = api.get(f"/api/v1/zap/targets/{target}/runs")
    zap_run_id = args.zap_run_id or (runs[0]["run_id"] if runs else None)
    query = {"level": args.level, "verified_only": str(args.verified_only).lower()}
    if zap_run_id:
        query["zap_run_id"] = zap_run_id
    if args.scan_id:
        query["scan_id"] = args.scan_id
    evaluation = api.get(
        f"/api/v1/evaluation/targets/{target}?{urllib.parse.urlencode(query)}"
    )
    if evaluation.get("ground_truth", {}).get("sha256") != gt_sha:
        raise SystemExit(
            "the backend evaluated a different ground-truth version than the repository's"
        )

    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    experiment_id = f"{stamp}-{target}"
    folder = EXPERIMENTS / experiment_id
    folder.mkdir(parents=True)
    shutil.copyfile(gt_src, folder / "ground-truth.yaml")
    shutil.copyfile(REPO / gt.specification, folder / "specification.yaml")
    src_ver = verification_dir(gt_src, gt)
    dst_ver = verification_dir(folder / "ground-truth.yaml", gt)
    if src_ver.is_dir():
        shutil.copytree(src_ver, dst_ver)
    if zap_run_id:
        dump(
            folder / "zap-run.json",
            api.get(f"/api/v1/zap/targets/{target}/runs/{zap_run_id}"),
        )
    provenance = None
    if args.scan_id:
        export = api.get(f"/api/v1/scans/{args.scan_id}/export")
        provenance = export.get("execution_mode")
        dump(folder / "ai-scan-export.json", export)
    dump(folder / "evaluation.json", evaluation)

    zap_health = api.get("/api/v1/zap/health")
    files = {
        str(p.relative_to(folder)): sha256(p)
        for p in sorted(folder.rglob("*"))
        if p.is_file() and p.name not in ("manifest.json", "recompute.json")
    }
    manifest = {
        "experiment_id": experiment_id,
        "recorded_at": datetime.now(UTC).isoformat(),
        "note": args.note,
        "target_id": target,
        "parameters": {"level": args.level, "verified_only": args.verified_only},
        "ground_truth": {
            "id": gt.id,
            "version": gt.version,
            "completeness": gt.completeness,
            "sha256": gt_sha,
        },
        "zap": {
            "run_id": zap_run_id,
            "version": zap_health.get("version"),
            "mode": zap_health.get("mode"),
        },
        "ai": {"scan_id": args.scan_id, "provenance": provenance},
        "simulated": provenance == "simulated",
        "files": files,
        "recompute": f"python infra/scripts/experiment.py recompute evaluation/experiments/{experiment_id}",
    }
    dump(folder / "manifest.json", manifest)
    print(f"recorded {folder.relative_to(REPO)} ({len(files)} files)")
    if provenance == "simulated":
        print("  NOTE: the AI scan is SIMULATED - not an experimental result")
    return cmd_recompute(folder)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    rec = sub.add_parser(
        "record", help="save raw results + evaluation, then recompute offline"
    )
    rec.add_argument("--target", required=True)
    rec.add_argument("--scan-id")
    rec.add_argument(
        "--zap-run-id", help="default: the latest stored ZAP run of the target"
    )
    rec.add_argument("--level", choices=("endpoint", "parameter"), default="endpoint")
    rec.add_argument("--verified-only", action="store_true")
    rec.add_argument("--note")
    rec.add_argument(
        "--base-url", default=os.environ.get("AISEC_BASE_URL", "http://127.0.0.1:8088")
    )
    rc = sub.add_parser("recompute", help="recompute a recorded experiment offline")
    rc.add_argument("folder", type=Path)
    args = parser.parse_args()
    return cmd_record(args) if args.command == "record" else cmd_recompute(args.folder)


if __name__ == "__main__":
    sys.exit(main())
