"""`aisec-worker eval ...`: ground-truth verification on the running lab (docs/EVALUATION.md)."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from aisec_worker.config import Settings


def add_parser(sub: argparse._SubParsersAction) -> None:  # type: ignore[type-arg]
    ev = sub.add_parser("eval", help="experimental evaluation: ground-truth verification")
    actions = ev.add_subparsers(dest="eval_command", required=True)
    verify = actions.add_parser(
        "verify-gt",
        help="check the passive ground-truth entries of a lab target through ZAP's proxy",
    )
    verify.add_argument("--ground-truth", type=Path, required=True, help="ground-truth YAML file")
    verify.add_argument("--unit", action="append", help="only these entry ids; repeatable")
    verify.add_argument("--no-write", action="store_true", help="print only; save no record")


def _out(text: str = "") -> None:
    sys.stdout.write(text + "\n")


def cmd_verify_gt(args: argparse.Namespace, settings: Settings) -> int:
    from aisec_worker.enforcement import RateLimiter, RegistryResolver, ScopeValidator, load_targets
    from aisec_worker.evaluation.ground_truth import load_ground_truth
    from aisec_worker.evaluation.verify import verify_passive, write_run
    from aisec_worker.policy_files import find_policy_file
    from aisec_worker.zap.client import ZapProxyChannel

    gt, sha = load_ground_truth(args.ground_truth)
    path = find_policy_file("lab-targets.yaml", settings.lab_targets_path)
    if path is None:
        _out("policies/lab-targets.yaml not found")
        return 2
    registry = load_targets(path)
    proxy = ZapProxyChannel(settings.zap_proxy_url or settings.zap_api_url)
    try:
        run = verify_passive(
            gt,
            sha,
            registry=registry,
            scope=ScopeValidator(registry, RegistryResolver(registry)),
            rate_limiter=RateLimiter(registry),
            fetch=proxy.fetch,
            only=set(args.unit) if args.unit else None,
        )
    finally:
        proxy.close()
    for r in run.results:
        detail = r.note or "; ".join(r.observed.get("failed_checks", [])) or "matches expectation"
        status = r.observed.get("status", "-")
        _out(f"{r.unit_id:8} {r.kind:12} {r.status:9} HTTP {status!s:4} {detail}")
    counts = {s: sum(r.status == s for r in run.results) for s in ("verified", "failed", "not_run")}
    _out(f"{gt.id}: {counts['verified']} verified, {counts['failed']} failed, "
         f"{counts['not_run']} not run (active entries need the executor)")  # fmt: skip
    if not args.no_write:
        _out(f"raw record: {write_run(args.ground_truth, gt, run)}")
    return 1 if counts["failed"] else 0


def run(args: argparse.Namespace, settings: Settings) -> int:
    if args.eval_command == "verify-gt":
        return cmd_verify_gt(args, settings)
    return 2
