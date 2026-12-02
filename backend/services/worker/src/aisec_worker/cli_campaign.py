"""``aisec-worker campaign ...``: the seven-agent workflow on the mock API, human in the loop.

    campaign plan     [--scan-id ID] [--spec FILE]   steps 1-5; prints the plan and its hash
    campaign approve  --scan-id ID --approver NAME --plan-hash HASH [--reject] [--comment C]
    campaign execute  --scan-id ID                   steps 6-8; writes report.md
    campaign status   --scan-id ID [--json]
    campaign demo     [--scan-id ID]                 plan, ask a human on the terminal, execute

Execution is SIMULATED: the isolated testing service is the in-memory simulation
of the mock Library API (``demo/mock_lab.py``). Nothing is sent to any system.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

from aisec_worker.agents.base import AgentRunner
from aisec_worker.catalogue import load_catalogue
from aisec_worker.config import Settings
from aisec_worker.contracts.scope import LabScope
from aisec_worker.demo.mock_lab import mock_evidence_provider, mock_scope, mock_spec
from aisec_worker.errors import ConfigurationError, ExecutionNotAuthorizedError
from aisec_worker.execution import SimulatedExecutionService
from aisec_worker.policy import StaticAuthorizationSource
from aisec_worker.workflow.base import CampaignDeps
from aisec_worker.workflow.campaign import SecurityTestingCampaign
from aisec_worker.workflow.contracts import ScanPhase, ScanState
from aisec_worker.workflow.store import FileCampaignStore

DEFAULT_STORE = Path("out/campaigns")


def add_parser(sub: argparse._SubParsersAction) -> None:  # type: ignore[type-arg]
    campaign = sub.add_parser("campaign", help="seven-agent workflow (simulated execution)")
    actions = campaign.add_subparsers(dest="campaign_command", required=True)

    def common(p: argparse.ArgumentParser, scan_required: bool = True) -> None:
        p.add_argument("--scan-id", required=scan_required, default=None)
        p.add_argument("--store", default=str(DEFAULT_STORE), help="campaign directory")

    plan = actions.add_parser("plan", help="steps 1-5, ends awaiting approval")
    common(plan, scan_required=False)
    plan.add_argument("--spec", help="OpenAPI file (default: bundled mock Library API)")
    approve = actions.add_parser("approve", help="record a human approval decision")
    common(approve)
    approve.add_argument("--approver", required=True, help="your name / identity")
    approve.add_argument("--plan-hash", required=True, help="full plan hash printed by 'plan'")
    approve.add_argument("--reject", action="store_true")
    approve.add_argument("--comment", default="")
    execute = actions.add_parser("execute", help="steps 6-8 (only after approval)")
    common(execute)
    status = actions.add_parser("status", help="show a campaign")
    common(status)
    status.add_argument("--json", action="store_true")
    demo = actions.add_parser("demo", help="plan, ask for approval here, execute")
    common(demo, scan_required=False)


def _new_scan_id() -> str:
    return "scan-" + datetime.now(UTC).strftime("%Y%m%d-%H%M%S")


def _campaign(
    settings: Settings, args: argparse.Namespace, *, create: bool
) -> SecurityTestingCampaign:
    root = Path(args.store)
    scan_id = args.scan_id or _new_scan_id()
    scope_file = root / scan_id / "scope.json"
    spec_file = root / scan_id / "spec.yaml"
    if create:
        if scope_file.exists():
            raise ExecutionNotAuthorizedError(f"campaign {scan_id} already exists")
        scope = mock_scope(scan_id, now=datetime.now(UTC))
        spec = Path(args.spec).read_bytes() if getattr(args, "spec", None) else mock_spec()
        scope_file.parent.mkdir(parents=True, exist_ok=True)
        scope_file.write_text(scope.model_dump_json(indent=2), encoding="utf-8")
        spec_file.write_bytes(spec)
    else:
        if not scope_file.exists():
            raise ConfigurationError(f"no campaign {scan_id} in {root}")
        scope = LabScope.model_validate_json(scope_file.read_text(encoding="utf-8"))
        spec = spec_file.read_bytes()

    def service_factory(sid: str, counts: dict, budget: int) -> SimulatedExecutionService:  # type: ignore[type-arg]
        return SimulatedExecutionService(scan_id=sid, approved=dict(counts), budget=max(budget, 1))

    deps = CampaignDeps(
        runner=AgentRunner(settings),
        catalogue=load_catalogue(
            settings.safe_catalogue_path, expected_sha256=settings.safe_catalogue_sha256
        ),
        scope=scope,
        authorizations=StaticAuthorizationSource(scope.authorization),
        spec=spec,
        spec_name=Path(args.spec).name if getattr(args, "spec", None) else "mock-library-api.yaml",
        store=FileCampaignStore(root),
        execution_service_factory=service_factory,
        evidence_provider=mock_evidence_provider(),
        simulated=True,
    )
    return SecurityTestingCampaign(deps)


def _out(text: str = "") -> None:
    sys.stdout.write(text + "\n")


def _print_plan(state: ScanState) -> None:
    _out(f"\nCampaign {state.scan_id}: {state.phase.value}")
    for stage in state.stages:
        _out(f"  [{stage.status:9}] {stage.stage:<24} {stage.note or ''}")
    if state.policy_gate:
        inventory = {e.ref: e for e in (state.inventory.endpoints if state.inventory else [])}
        _out("\nTests awaiting approval (SIMULATED execution):")
        for t in state.policy_gate.executable:
            ep = inventory.get(t.endpoint_ref)
            where = f"{ep.method} {ep.path}" if ep else t.endpoint_ref
            _out(
                f"  {t.ref} {t.priority} {t.category.code:<10} {t.technique_id:<40} "
                f"{where} as {t.auth_profile}"
            )
    if state.approval_request:
        _out(f"\nPlan hash: {state.approval_request.plan_sha256}")
        _out(f"Expires:   {state.approval_request.expires_at.isoformat(timespec='minutes')}")


def _print_result(state: ScanState, store: Path) -> None:
    _print_plan(state)
    if state.findings:
        _out("\nFindings:")
        for v in state.findings.findings:
            f = v.finding
            score = f" CVSS {v.cvss_score}" if v.cvss_score is not None else ""
            _out(
                f"  {f.ref} {f.classification:<14} {f.severity:<8}{score:<10} "
                f"{f.category.code} {v.method} {v.path}"
            )
    if state.report:
        path = store / state.scan_id / "report.md"
        path.write_text(state.report.markdown, encoding="utf-8")
        _out(f"\nReport: {path}")


def run(args: argparse.Namespace, settings: Settings) -> int:
    command = args.campaign_command
    store = Path(args.store)
    if command == "plan":
        state = _campaign(settings, args, create=True).plan()
        _print_plan(state)
        if state.phase is ScanPhase.AWAITING_APPROVAL:
            _out(
                f"\nApprove with:\n  aisec-worker campaign approve --scan-id {state.scan_id} "
                f"--approver <your-name> --plan-hash {state.approval_request.plan_sha256}"
            )  # type: ignore[union-attr]
        return 0
    if command == "approve":
        decision = _campaign(settings, args, create=False).approve(
            approver=args.approver,
            plan_sha256=args.plan_hash,
            approve=not args.reject,
            comment=args.comment,
        )
        _out(
            f"Recorded: {decision.decision} by {decision.approver} "
            f"at {decision.decided_at.isoformat()}"
        )
        return 0
    if command == "execute":
        state = _campaign(settings, args, create=False).execute()
        _print_result(state, store)
        return 0
    if command == "status":
        campaign = _campaign(settings, args, create=False)
        state = campaign.state()
        if state is None:
            raise ConfigurationError(f"campaign {args.scan_id} has no state yet")
        if args.json:
            _out(state.model_dump_json(indent=2))
        else:
            _print_result(state, store) if state.report else _print_plan(state)
        return 0

    # demo: plan -> ask a human on this terminal -> execute
    campaign = _campaign(settings, args, create=True)
    state = campaign.plan()
    _print_plan(state)
    if state.phase is not ScanPhase.AWAITING_APPROVAL:
        return 0
    assert state.approval_request is not None
    if not sys.stdin.isatty():
        raise ExecutionNotAuthorizedError(
            "human approval needs an interactive terminal; use 'campaign approve' instead"
        )
    _out("\nHuman approval required. Execution is SIMULATED (mock lab), but the gate is real.")
    approver = input("Your name: ").strip()
    prefix = state.approval_request.plan_sha256[:8]
    answer = input(
        f"Type the first 8 characters of the plan hash ({prefix[:4]}...) to APPROVE, "
        "anything else to reject: "
    ).strip()
    approved = answer == prefix
    campaign.approve(
        approver=approver,
        plan_sha256=state.approval_request.plan_sha256,
        approve=approved,
        comment="interactive demo",
    )
    if not approved:
        _out("Rejected. Nothing will be executed.")
        return 0
    _print_result(campaign.execute(), store)
    return 0


def to_json(state: ScanState) -> str:
    return json.dumps(state.model_dump(mode="json"), indent=2)
