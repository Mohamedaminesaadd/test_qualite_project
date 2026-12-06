#!/usr/bin/env python3
"""Final validation of the running platform (make validate).

Checks the deployed system end to end through its public interfaces and saves every raw
response under out/validation/<UTC timestamp>/ so the results can be audited and reproduced:

  1. ollama           the API reaches Ollama (version reported by /ready)
  2. agents           real (non-simulated) agent executions recorded for the latest lab scan
  3. persistence      records survive a restart of the API container (PostgreSQL volume)
  4. enforcement      lab gate / attestation, isolation script, refusals through the real stack
  5. zap              passive run through ZAP; an out-of-scope path is refused by the
                      ScopeValidator; alerts are compared with the previous run (reproducibility)
  6. comparison       precision / recall / F1 / confusion matrices from stored real results
  7. report           PDF and JSON export of a scan report (8 sections)
  8. lab_execution    whether an approved scan has executed in the lab

Outcomes: PASS, FAIL, PENDING (needs a human step, e.g. approval) or SKIP. Exit status 1 when
any check FAILs.

This script never approves, rejects or cancels a scan, never creates identities or tokens and
never enables lab execution or active scanning: approval stays a human decision. Simulated
data is reported as SIMULATED and never used as an experimental result.

Usage: python infra/scripts/validate_system.py [--base-url URL] [--no-restart] [--no-zap-run]
       Token: $AISEC_TOKEN, or infra/secrets/api_token.txt (never printed).
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[2]
COMPOSE = ["docker", "compose", "-f", str(REPO / "infra" / "compose.yml")]
WORKER_DIR = REPO / "backend" / "services" / "worker"
VENV_BIN = REPO / "backend" / ".venv" / "bin"
REPORT_SECTIONS = (
    "executive_summary",
    "target",
    "agent_workflow",
    "security_findings",
    "evidence",
    "zap_results",
    "comparative_evaluation",
    "recommendations",
)
# The same five read-only requests as the reference run; one path outside the target's
# scope (path_prefixes: [/api]) that the ScopeValidator must refuse.
LIBRARY_PATHS = [
    "/api/books",
    "/api/books?search=dune",
    "/api/books?limit=10000",
    "/api/members/1",
    "/api/admin/reports",
]
OUT_OF_SCOPE = "/internal/status"


@dataclass
class Check:
    name: str
    outcome: str = "PASS"
    summary: str = ""
    details: dict[str, Any] = field(default_factory=dict)

    def fail(self, why: str) -> None:
        self.outcome = "FAIL"
        self.summary = f"{self.summary}; {why}" if self.summary else why


class Api:
    def __init__(self, base: str, token: str, out: Path) -> None:
        if not base.startswith(("http://", "https://")):
            raise SystemExit(f"--base-url must be http(s): {base!r}")
        self.base, self._token, self.out = base.rstrip("/"), token, out

    def call(
        self,
        method: str,
        path: str,
        body: Any = None,
        *,
        auth: bool = True,
        token: str | None = None,
        raw: bool = False,
        timeout: float = 120,
    ) -> tuple[int, Any, dict[str, str]]:
        headers = {"Accept": "application/json"}
        bearer = token if token is not None else (self._token if auth else None)
        if bearer:
            headers["Authorization"] = f"Bearer {bearer}"
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        url = self.base + path  # scheme checked in __init__
        req = urllib.request.Request(url, data=data, method=method, headers=headers)  # noqa: S310
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310
                status, payload, hdrs = r.status, r.read(), dict(r.headers)
        except urllib.error.HTTPError as e:
            status, payload, hdrs = e.code, e.read(), dict(e.headers)
        if raw:
            return status, payload, hdrs
        try:
            return status, json.loads(payload or b"null"), hdrs
        except json.JSONDecodeError:
            return status, payload.decode(errors="replace")[:500], hdrs

    def save(self, name: str, data: Any) -> None:
        (self.out / name).write_text(json.dumps(data, indent=2, default=str) + "\n")


def _run(
    cmd: list[str],
    *,
    cwd: Path = REPO,
    env: dict[str, str] | None = None,
    timeout: int = 300,
):
    return subprocess.run(  # noqa: S603 (fixed argument lists)
        cmd,
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def wait_ready(api: Api, seconds: int = 120) -> dict[str, Any] | None:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            status, body, _ = api.call("GET", "/ready", auth=False, timeout=10)
            if status == 200:
                return body
        except OSError:
            pass
        time.sleep(3)
    return None


def scans(api: Api) -> list[dict[str, Any]]:
    _, body, _ = api.call("GET", "/api/v1/scans?limit=100")
    return body["items"] if isinstance(body, dict) else []


# --------------------------------------------------------------------------------------------
def check_ollama(api: Api) -> Check:
    c = Check("ollama")
    ready = wait_ready(api, 30)
    api.save("ready.json", ready)
    if not ready:
        c.fail("/ready did not answer 200")
        return c
    checks = ready["checks"]
    c.details = checks
    if not checks.get("ollama"):
        c.fail("the API cannot reach Ollama")
    else:
        c.summary = f"Ollama {checks['ollama']} reachable from the backend"
    return c


def check_agents(api: Api, all_scans: list[dict[str, Any]]) -> Check:
    c = Check("agents")
    lab = [s for s in all_scans if s["execution_mode"] == "lab"]
    if not lab:
        c.outcome, c.summary = (
            "PENDING",
            "no lab scan yet: start one (see docs/DEMO.md)",
        )
        return c
    scan = lab[0]
    _, agents, _ = api.call("GET", f"/api/v1/scans/{scan['scan_id']}/agents")
    _, workflow, _ = api.call("GET", f"/api/v1/scans/{scan['scan_id']}/workflow")
    api.save(f"agents-{scan['scan_id']}.json", agents)
    api.save(f"workflow-{scan['scan_id']}.json", workflow)
    runs = [a for a in agents if a["status"] == "succeeded"]
    models = sorted({m for a in runs for m in a.get("models") or []})
    order = [a["key"] for a in workflow["agents"] if a["status"] == "succeeded"]
    c.details = {
        "scan_id": scan["scan_id"],
        "status": scan["status"],
        "simulated": workflow.get("simulated"),
        "agents": {a["key"]: a["status"] for a in workflow["agents"]},
        "executions": [
            {
                k: a.get(k)
                for k in (
                    "agent_key",
                    "stage",
                    "unit",
                    "status",
                    "duration_s",
                    "models",
                    "error_code",
                )
            }
            for a in agents
        ],
        "models": models,
    }
    failed = [a for a in agents if a["status"] == "failed"]
    if workflow.get("simulated"):
        c.fail("latest lab scan reports simulated=true")
    elif failed:
        c.fail(
            f"{len(failed)} agent execution(s) failed: {failed[0].get('error_code')}"
        )
    elif len(order) >= 2:
        c.summary = (
            f"{scan['scan_id']}: {len(runs)} real LLM executions ({', '.join(models)}); "
            f"agents completed in order: {' -> '.join(order)}"
        )
        if scan["status"] == "RUNNING":
            c.summary += " (still running)"
    else:
        c.outcome = "PENDING"
        c.summary = f"{scan['scan_id']} is {scan['status']}: fewer than two agents completed so far"
    return c


def check_persistence(api: Api, restart: bool) -> Check:
    c = Check("persistence")

    def snapshot() -> dict[str, Any]:
        snap: dict[str, Any] = {"scans": sorted(s["scan_id"] for s in scans(api))}
        for target in ("library-lab", "juice-shop"):
            _, runs, _ = api.call("GET", f"/api/v1/zap/targets/{target}/runs")
            snap[f"zap_runs:{target}"] = sorted(r["run_id"] for r in runs or [])
        _, audit, _ = api.call("GET", "/api/v1/audit-logs/verify")
        snap["audit"] = audit
        return snap

    before = snapshot()
    if not restart:
        c.outcome, c.summary, c.details = (
            "SKIP",
            "--no-restart given",
            {"before": before},
        )
        return c
    started = time.monotonic()
    result = _run([*COMPOSE, "restart", "api"], timeout=180)
    if result.returncode != 0:
        c.fail(f"docker compose restart api failed: {result.stderr.strip()[:200]}")
        return c
    if not wait_ready(api, 180):
        c.fail("API not ready after restart")
        return c
    after = snapshot()
    c.details = {
        "before": before,
        "after": after,
        "restart_s": round(time.monotonic() - started, 1),
    }
    lost = {
        k: sorted(set(before[k]) - set(after[k]))
        for k in before
        if k != "audit" and set(before[k]) - set(after[k])
    }
    if lost:
        c.fail(f"records missing after restart: {lost}")
    elif not (after["audit"] or {}).get("ok"):
        c.fail(
            f"audit chain not intact after restart: {(after['audit'] or {}).get('message')}"
        )
    else:
        c.summary = (
            f"API container restarted; {len(after['scans'])} scans, "
            f"{sum(len(after[k]) for k in after if k.startswith('zap_runs'))} ZAP runs and the "
            "audit chain are intact (PostgreSQL volume)"
        )
    return c


def check_enforcement(api: Api) -> Check:
    c = Check("enforcement")
    results: dict[str, Any] = {}

    # Lab gate evaluated as if it were enabled: only the attestation decides (read-only).
    env = {**os.environ, "LAB_EXECUTION_ENABLED": "true"}
    status = _run(
        [str(VENV_BIN / "aisec-worker"), "security", "status", "--json"],
        cwd=WORKER_DIR,
        env=env,
    )
    try:
        gate = json.loads(status.stdout)
    except json.JSONDecodeError:
        gate = {"error": status.stderr.strip()[:300]}
    results["attestation_gate_if_enabled"] = {
        k: gate.get(k) for k in ("lab_execution_gate", "gate_detail", "audit_chain")
    }
    worker = _run(
        [
            *COMPOSE,
            "exec",
            "-T",
            "worker",
            "aisec-worker",
            "security",
            "status",
            "--json",
        ]
    )
    try:
        wgate = json.loads(worker.stdout)
        results["worker_container_gate"] = {
            k: wgate.get(k) for k in ("lab_execution_gate", "gate_detail")
        }
    except json.JSONDecodeError:
        results["worker_container_gate"] = {"error": worker.stderr.strip()[:300]}

    iso = _run(
        [str(REPO / "infra" / "scripts" / "verify-lab-isolation.sh")], timeout=600
    )
    (api.out / "isolation.txt").write_text(iso.stdout + iso.stderr)
    results["isolation_script"] = {
        "exit": iso.returncode,
        "summary": [
            ln.strip()
            for ln in iso.stdout.splitlines()
            if "passed" in ln or "FAIL" in ln
        ][-6:],
    }

    probes: list[tuple[str, int, Any, set[int]]] = []
    s, b, _ = api.call("GET", "/api/v1/scans", auth=False)
    probes.append(("no token -> 401", s, b, {401}))
    s, b, _ = api.call("GET", "/api/v1/scans", token="not-a-valid-token")  # noqa: S106
    probes.append(("invalid token -> 401", s, b, {401}))
    s, b, _ = api.call(
        "POST", "/api/v1/zap/targets/example-com/passive-scan", {"paths": ["/"]}
    )
    probes.append(("unregistered target -> 404", s, b, {404}))
    policy = (REPO / "policies" / "zap-active-scan.yaml").read_text()
    if "enabled: false" in policy:
        _, me, _ = api.call("GET", "/api/v1/me")
        if me.get("is_admin"):
            s, b, _ = api.call(
                "POST",
                "/api/v1/zap/targets/juice-shop/active-scan",
                {"approver": me["username"]},
            )
            probes.append(
                ("active scan while disabled -> 403 ZAP-ASCAN-DISABLED", s, b, {403})
            )
    results["probes"] = [
        {
            "probe": p,
            "status": s,
            "expected": sorted(e),
            "error": (b or {}).get("error") if isinstance(b, dict) else None,
        }
        for p, s, b, e in probes
    ]
    c.details = results

    for p, s, b, expected in probes:
        if s not in expected:
            c.fail(f"{p}: got {s}")
        if (
            "ZAP-ASCAN" in p
            and isinstance(b, dict)
            and b.get("error") != "ZAP-ASCAN-DISABLED"
        ):
            c.fail(f"active scan refusal reason {b.get('error')!r}")
    if iso.returncode != 0:
        c.fail(f"isolation script exit {iso.returncode} (see isolation.txt)")
    gate_state = results["attestation_gate_if_enabled"].get("lab_execution_gate")
    if c.outcome == "PASS":
        c.summary = (
            f"{len(probes)} refusals as expected; isolation script passed; worker gate "
            f"{results['worker_container_gate'].get('lab_execution_gate')}"
        )
        if gate_state != "open":
            c.outcome = "PENDING"
            c.summary += (
                f"; self-test attestation not current ({results['attestation_gate_if_enabled'].get('gate_detail')})"
                " - run make security-selftest"
            )
    return c


def check_zap(api: Api, run_scan: bool) -> tuple[Check, str | None]:
    c = Check("zap")
    _, health, _ = api.call("GET", "/api/v1/zap/health")
    _, runs, _ = api.call("GET", "/api/v1/zap/targets/library-lab/runs")
    previous = runs[0]["run_id"] if runs else None
    c.details = {"health": health, "previous_run": previous}
    if not isinstance(health, dict) or not health.get("reachable"):
        c.fail("ZAP not reachable")
        return c, None
    if health.get("mode") != "safe":
        c.fail(f"ZAP mode is {health.get('mode')!r}, expected safe")
    if not run_scan:
        c.outcome, c.summary = (
            ("SKIP", "--no-zap-run given")
            if c.outcome == "PASS"
            else (c.outcome, c.summary)
        )
        return c, previous
    status, report, _ = api.call(
        "POST",
        "/api/v1/zap/targets/library-lab/passive-scan",
        {"paths": [*LIBRARY_PATHS, OUT_OF_SCOPE], "fresh_session": True},
        timeout=600,
    )
    api.save("zap-passive-run.json", report)
    if status != 200:
        c.fail(f"passive scan returned {status}: {report}")
        return c, previous
    run_id = report.get("run_id") or report.get("scan_id")
    obs = report.get("observations", [])
    refused = [o for o in obs if o.get("outcome") == "refused"]
    c.details.update(
        run_id=run_id,
        sent=report.get("sent"),
        refused=report.get("refused"),
        failed=report.get("failed"),
        refusals=[
            {k: o.get(k) for k in ("path", "url", "rule", "reason")} for o in refused
        ],
        alerts=len((report.get("alerts") or {}).get("alerts", [])),
    )
    if report.get("sent") != len(LIBRARY_PATHS) or report.get("failed"):
        c.fail(
            f"expected {len(LIBRARY_PATHS)} sent and 0 failed, got {report.get('sent')}/{report.get('failed')}"
        )
    if len(refused) != 1:
        c.fail(f"the out-of-scope path was not refused exactly once ({len(refused)})")

    # Reproducibility: same requests -> same confusion matrix as the previous run.
    def confusion(run: str | None) -> dict[str, Any] | None:
        if not run:
            return None
        _, ev, _ = api.call(
            "GET", f"/api/v1/evaluation/targets/library-lab?zap_run_id={run}"
        )
        return ((ev or {}).get("systems", {}).get("zap") or {}).get("confusion")

    before, after = confusion(previous), confusion(run_id)
    c.details["reproducibility"] = {"previous": before, "this_run": after}
    if c.outcome == "PASS":
        same = before is None or before == after
        c.summary = (
            f"run {run_id}: {report.get('sent')} sent through ZAP, out-of-scope path refused "
            f"({refused[0].get('rule') if refused else '?'}), "
            f"{c.details['alerts']} alerts; confusion "
            + ("identical to" if same else "DIFFERENT from")
            + f" previous run {previous}"
        )
        if not same:
            c.fail("ZAP results not reproducible across identical runs (see details)")
    return c, run_id


def check_comparison(api: Api, all_scans: list[dict[str, Any]]) -> Check:
    c = Check("comparison")
    out: dict[str, Any] = {}
    for target in ("library-lab", "juice-shop"):
        done = [
            s for s in all_scans
            if s["target_id"] == target and s["status"] == "COMPLETED" and s["execution_mode"] == "lab"
        ]  # fmt: skip
        query = f"?scan_id={done[0]['scan_id']}" if done else ""
        status, ev, _ = api.call("GET", f"/api/v1/evaluation/targets/{target}{query}")
        api.save(f"evaluation-{target}.json", ev)
        if status != 200 or not ev.get("available"):
            c.fail(f"{target}: evaluation unavailable ({status})")
            continue
        row: dict[str, Any] = {
            "ground_truth": ev["ground_truth"].get("id"),
            "completeness": ev["ground_truth"].get("completeness"),
        }
        for system in ("zap", "ai"):
            sys_ev = ev["systems"][system]
            row[system] = (
                {
                    k: sys_ev.get(k)
                    for k in (
                        "provenance",
                        "run_id",
                        "scores",
                        "confusion",
                        "duration_s",
                    )
                }
                if sys_ev.get("available")
                else {"available": False, "reason": sys_ev.get("reason")}
            )
            if sys_ev.get("available") and sys_ev.get("provenance") != "lab":
                c.fail(
                    f"{target} {system}: provenance {sys_ev.get('provenance')!r} is not lab"
                )
        out[target] = row
    c.details = out
    if c.outcome != "PASS":
        return c
    zap = {t: r["zap"].get("scores") for t, r in out.items()}
    ai_ready = any(r["ai"].get("scores") for r in out.values())
    c.summary = "ZAP " + "; ".join(
        f"{t}: P={_f(s, 'precision')} R={_f(s, 'recall')} F1={_f(s, 'f1')}"
        for t, s in zap.items()
    )
    if not ai_ready:
        c.outcome = "PENDING"
        c.summary += "; AI column needs a COMPLETED lab scan (human approval pending)"
    return c


def _f(scores: dict[str, Any] | None, key: str) -> str:
    v = (scores or {}).get(key)
    return "n/a" if v is None else f"{v:.3f}"


def check_report(api: Api, all_scans: list[dict[str, Any]]) -> Check:
    c = Check("report")
    if not all_scans:
        c.outcome, c.summary = "PENDING", "no scan to report on"
        return c
    ranked = sorted(
        all_scans,
        key=lambda s: (
            s["status"] == "COMPLETED",
            s["execution_mode"] == "lab",
            s["created_at"],
        ),
        reverse=True,
    )
    scan_id = ranked[0]["scan_id"]
    status, doc, _ = api.call("GET", f"/api/v1/reports/{scan_id}/document")
    api.save(f"report-{scan_id}.json", doc)
    pstatus, pdf, headers = api.call(
        "GET", f"/api/v1/reports/{scan_id}/pdf", raw=True, timeout=300
    )
    if pstatus == 200:
        (api.out / f"report-{scan_id}.pdf").write_bytes(pdf)
    missing = [s for s in REPORT_SECTIONS if status != 200 or s not in doc]
    prov = doc.get("provenance", {}) if isinstance(doc, dict) else {}
    c.details = {
        "scan_id": scan_id,
        "json_status": status,
        "pdf_status": pstatus,
        "pdf_bytes": len(pdf) if pstatus == 200 else 0,
        "content_type": headers.get("Content-Type"),
        "missing_sections": missing,
        "provenance": prov,
    }
    if missing:
        c.fail(f"JSON report missing sections {missing}")
    if pstatus != 200 or not pdf.startswith(b"%PDF-"):
        c.fail(f"PDF export failed ({pstatus})")
    if c.outcome == "PASS":
        c.summary = (
            f"{scan_id}: JSON (8 sections) and PDF ({len(pdf)} bytes) exported"
            + (" - SIMULATED scan" if prov.get("simulated") else "")
            + (
                ""
                if prov.get("completed")
                else f" - partial report (scan {prov.get('scan_status')})"
            )
        )
    return c


def check_lab_execution(api: Api, all_scans: list[dict[str, Any]]) -> Check:
    c = Check("lab_execution")
    lab = [s for s in all_scans if s["execution_mode"] == "lab"]
    done = [s for s in lab if s["status"] == "COMPLETED"]
    if done:
        scan = done[0]
        _, detail, _ = api.call("GET", f"/api/v1/scans/{scan['scan_id']}")
        c.details = {
            "scan_id": scan["scan_id"],
            "counts": detail.get("counts"),
            "approval": detail.get("approval_decision"),
        }
        decision = detail.get("approval_decision") or {}
        executed = (detail.get("counts") or {}).get("tests_executed") or (
            detail.get("counts") or {}
        ).get("executions")
        c.summary = (
            f"{scan['scan_id']} executed in the lab after approval by {decision.get('approver', '?')}"
            + (f" ({executed} test executions)" if executed is not None else "")
        )
        return c
    waiting = [s for s in lab if s["status"] == "WAITING_FOR_APPROVAL"]
    running = [s for s in lab if s["status"] in ("PENDING", "RUNNING", "EXECUTING")]
    c.outcome = "PENDING"
    if waiting:
        c.summary = (
            f"{waiting[0]['scan_id']} awaits human approval by a separate approver "
            "(this script never approves)"
        )
    elif running:
        c.summary = f"{running[0]['scan_id']} is {running[0]['status']} (planning on the real model)"
    else:
        c.summary = "no lab scan has executed yet"
    c.details = {
        "lab_scans": [
            {k: s[k] for k in ("scan_id", "status", "target_id")} for s in lab
        ]
    }
    return c


# --------------------------------------------------------------------------------------------
def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument(
        "--base-url", default=os.environ.get("AISEC_BASE_URL", "http://127.0.0.1:8088")
    )
    parser.add_argument(
        "--no-restart", action="store_true", help="skip the API restart (persistence)"
    )
    parser.add_argument(
        "--no-zap-run", action="store_true", help="do not start a passive ZAP run"
    )
    parser.add_argument("--out", type=Path, default=REPO / "out" / "validation")
    args = parser.parse_args()

    token = (
        os.environ.get("AISEC_TOKEN")
        or (REPO / "infra" / "secrets" / "api_token.txt").read_text().strip()
    )
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    out = args.out / stamp
    out.mkdir(parents=True, exist_ok=True)
    api = Api(args.base_url, token, out)

    checks: list[Check] = []

    def run(fn, *a):  # type: ignore[no-untyped-def]
        try:
            result = fn(*a)
        except Exception as exc:  # noqa: BLE001 - a crashed check is a failed check
            result = Check(
                fn.__name__.removeprefix("check_"),
                "FAIL",
                f"{type(exc).__name__}: {exc}",
            )
        check = result[0] if isinstance(result, tuple) else result
        checks.append(check)
        print(f"  {check.outcome:<7} {check.name:<14} {check.summary}", flush=True)
        return result

    print(
        f"Validating {args.base_url} -> {out.relative_to(REPO) if out.is_relative_to(REPO) else out}"
    )
    run(check_ollama, api)
    all_scans = scans(api)
    run(check_agents, api, all_scans)
    run(check_persistence, api, not args.no_restart)
    run(check_enforcement, api)
    run(check_zap, api, not args.no_zap_run)
    run(check_comparison, api, all_scans)
    run(check_report, api, all_scans)
    run(check_lab_execution, api, all_scans)

    summary = {
        "validated_at": stamp,
        "base_url": args.base_url,
        "outcomes": {
            c.outcome: sum(x.outcome == c.outcome for x in checks) for c in checks
        },
        "checks": [asdict(c) for c in checks],
        "notes": [
            "Raw API responses are saved next to this file.",
            "PENDING = needs a human step (approval, self-test); this script never approves.",
        ],
    }
    api.save("summary.json", summary)
    lines = [
        f"# System validation {stamp}",
        "",
        "| Check | Outcome | Summary |",
        "|---|---|---|",
    ]
    lines += [
        f"| {c.name} | {c.outcome} | {c.summary.replace('|', '/')} |" for c in checks
    ]
    (out / "summary.md").write_text("\n".join(lines) + "\n")
    print(f"Summary: {summary['outcomes']}  ({out / 'summary.md'})")
    return 1 if any(c.outcome == "FAIL" for c in checks) else 0


if __name__ == "__main__":
    sys.exit(main())
