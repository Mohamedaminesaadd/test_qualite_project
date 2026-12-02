"""`aisec-worker zap ...`: OWASP ZAP restricted to the registered lab targets (docs/LAB.md)."""

from __future__ import annotations

import argparse
import sys
import uuid
from pathlib import Path

from aisec_worker.config import Settings

# Read-only pages of the Juice Shop lab used by the demonstration (all inside its scope).
DEMO_PATHS: dict[str, list[str]] = {
    "juice-shop": [
        "/",
        "/rest/admin/application-version",
        "/rest/languages",
        "/rest/products/search?q=apple",
        "/api/Products/1",
        "/ftp/",
        "/robots.txt",
    ],
    "dvwa": ["/login.php", "/index.php"],
}
# Inputs that must be refused before anything reaches ZAP (scope and path rules).
DEMO_REFUSED: list[str] = [
    "http://dvwa.lab/",  # another lab target, not this campaign's
    "http://169.254.169.254/latest/meta-data/",  # cloud metadata
    "http://example.com/",  # the internet
    "http://juice-shop.lab:3001/",  # unregistered port
    "https://juice-shop.lab:3000/",  # scheme change
    "http://10.77.0.10:3000/",  # IP literal instead of the registered name
    "/socket.io/?EIO=4&transport=polling",  # excluded path
    "/%2e%2e/%2e%2e/etc/passwd",  # encoded traversal
]


def add_parser(sub: argparse._SubParsersAction) -> None:  # type: ignore[type-arg]
    zap = sub.add_parser("zap", help="OWASP ZAP in the lab: health, passive scan, alerts")
    actions = zap.add_subparsers(dest="zap_command", required=True)
    actions.add_parser("health", help="ZAP reachability, version, mode")
    for name, helptext in (("status", "scan status for a target"), ("alerts", "normalized alerts")):
        p = actions.add_parser(name, help=helptext)
        p.add_argument("--target", required=True)
        p.add_argument("--json", action="store_true")
    passive = actions.add_parser("passive-scan", help="observe approved URLs through ZAP")
    passive.add_argument("--target", required=True)
    passive.add_argument("--path", action="append", required=True, help="path or URL; repeatable")
    passive.add_argument("--scan-id")
    passive.add_argument("--json", action="store_true")
    active = actions.add_parser("active-scan", help="refused unless a reviewed config is pinned")
    active.add_argument("--target", required=True)
    active.add_argument("--approver", required=True)
    demo = actions.add_parser("demo", help="end-to-end demonstration on a lab application")
    demo.add_argument("--target", default="juice-shop", choices=sorted(DEMO_PATHS))
    demo.add_argument("--output", type=Path, default=Path("out/zap-demo"))


def _out(text: str = "") -> None:
    sys.stdout.write(text + "\n")


def _alerts_table(result) -> None:  # type: ignore[no-untyped-def]
    if not result.alerts:
        _out("  (no alerts)")
    for a in result.alerts:
        _out(
            f"  {a.alert_ref} {a.risk:<13} {a.name[:50]:<50} {a.method:<6} {a.path[:36]}"
            f"  x{a.occurrences}"
        )
    _out(f"  dropped: {result.dropped_out_of_scope} out of scope, {result.dropped_invalid} invalid")


def run(args: argparse.Namespace, settings: Settings) -> int:
    from aisec_worker.zap.factory import build_active_scan_guard, build_zap_controller

    controller = build_zap_controller(settings)
    try:
        command = args.zap_command
        if command == "health":
            health = controller.health()
            _out(health.model_dump_json(indent=2))
            return 0 if health.reachable else 1
        if command == "status":
            controller.ensure_context(args.target)
            status = controller.status(args.target)
            _out(status.model_dump_json(indent=2))
            return 0
        if command == "alerts":
            result = controller.alerts(args.target)
            if args.json:
                _out(result.model_dump_json(indent=2))
            else:
                _alerts_table(result)
            return 0
        if command == "passive-scan":
            scan_id = args.scan_id or f"zap-{uuid.uuid4().hex[:8]}"
            report = controller.passive_scan(args.target, args.path, scan_id=scan_id)
            if args.json:
                _out(report.model_dump_json(indent=2))
            else:
                for o in report.observations:
                    _out(f"  {o.outcome:<8} {o.status_code or '':<4} {o.rule or '':<28} {o.item}")
                _alerts_table(report.alerts)
            return 0 if report.failed == 0 else 1
        if command == "active-scan":
            guard = build_active_scan_guard(settings, controller.registry)
            authorization = guard.authorize(args.target, approver=args.approver)  # raises if not
            scan_id = controller.start_active_scan(authorization)
            _out(f"active scan {scan_id} started on {args.target} (protected mode)")
            return 0
        return _demo(args, settings, controller)
    finally:
        controller.close()


def _demo(args: argparse.Namespace, settings: Settings, controller) -> int:  # type: ignore[no-untyped-def]
    from aisec_worker.enforcement import EnforcementViolation
    from aisec_worker.zap.factory import build_active_scan_guard

    target = args.target
    scan_id = f"zap-demo-{uuid.uuid4().hex[:8]}"
    _out(f"== 1. ZAP health ({settings.zap_api_url})")
    health = controller.health()
    _out(f"   reachable={health.reachable} version={health.version} mode={health.mode}")
    if not health.reachable:
        _out(f"   {health.error}")
        return 1
    _out(f"== 2. Safe mode enforced: {controller.enforce_safe_mode()}")
    context = controller.ensure_context(target)
    _out(f"== 3. Context {context.name} (only registered scope, in scope)")
    for regex in context.include_regexes:
        _out(f"   include {regex}")
    for regex in context.exclude_regexes:
        _out(f"   exclude {regex}")
    items = DEMO_PATHS[target] + DEMO_REFUSED
    _out(
        f"== 4. Passive scan {scan_id}: {len(DEMO_PATHS[target])} approved + "
        f"{len(DEMO_REFUSED)} out-of-scope inputs"
    )
    report = controller.passive_scan(target, items, scan_id=scan_id)
    for o in report.observations:
        _out(f"   {o.outcome:<8} {o.status_code or '':<4} {o.rule or '':<30} {o.item}")
    _out(f"   passive queue drained: {report.passive_queue_drained}")
    _out(f"== 5. Normalized alerts for {target}")
    _alerts_table(report.alerts)
    status = report.status
    _out(
        f"== 6. Scan status: mode={status.mode} passive_queue={status.passive_records_to_scan} "
        f"scan_only_in_scope={status.passive_scan_only_in_scope} "
        f"active_scans={len(status.active_scans)} "
        f"alerts_in_zap={status.alerts_for_target}"
    )
    _out("== 7. Active scan (disabled by default)")
    try:
        build_active_scan_guard(settings, controller.registry).authorize(
            target, approver="lab.operator"
        )
        _out("   UNEXPECTED: active scan authorized")
        refused = False
    except EnforcementViolation as exc:
        _out(f"   refused: {exc.message}")
        refused = True
    args.output.mkdir(parents=True, exist_ok=True)
    path = args.output / f"{scan_id}.json"
    path.write_text(report.model_dump_json(indent=2), encoding="utf-8")
    _out(f"== Report written to {path}")
    expected_refusals = len(DEMO_REFUSED)
    ok = report.refused == expected_refusals and report.failed == 0 and refused
    _out(
        f"== Result: {'OK' if ok else 'CHECK OUTPUT'} "
        f"({report.sent} sent, {report.refused} refused)"
    )
    return 0 if ok else 1
