"""Human approval of a security campaign, enforced by code.

No agent and no LLM can approve, extend or alter a campaign:

* ``plan_sha256`` binds the approval to the scan, the target, the authorization,
  the catalogue version and the exact content hash of every executable test.
  Change one character of one test after approval and execution is refused.
* An approval names a human approver (agent identities are refused), may be
  rejected, and expires.
* ``verify_execution`` runs as the first step of the execution flow. It checks
  the decision, the hash, the expiry and the target authorization, and re-runs
  the deterministic security policy on every test. It either returns the exact
  set of tests the human approved or raises ``ExecutionNotAuthorizedError``.
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from datetime import datetime, timedelta

from aisec_worker.catalogue import content_sha256
from aisec_worker.contracts.test_plan import TestCaseSpec
from aisec_worker.enforcement.approval import AGENT_IDENTITIES
from aisec_worker.errors import ExecutionNotAuthorizedError
from aisec_worker.policy.security_policy import SecurityPolicy
from aisec_worker.workflow.contracts import ApprovalDecision, ApprovalRequest, ScanState
from aisec_worker.workflow.guards import require


def plan_sha256(
    *,
    scan_id: str,
    target_id: str,
    authorization_id: str,
    catalogue_sha256: str,
    tests: list[TestCaseSpec],
) -> str:
    canonical = json.dumps(
        {
            "scan_id": scan_id,
            "target_id": target_id,
            "authorization_id": authorization_id,
            "catalogue_sha256": catalogue_sha256,
            "tests": sorted(content_sha256(t) for t in tests),
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode()).hexdigest()


def state_plan_sha256(state: ScanState) -> str:
    if state.policy_gate is None or state.validated is None:
        raise ExecutionNotAuthorizedError("campaign has no validated, policy-checked plan")
    return plan_sha256(
        scan_id=state.scan_id,
        target_id=state.policy_gate.target_id,
        authorization_id=state.policy_gate.authorization_id,
        catalogue_sha256=state.validated.catalogue_sha256,
        tests=state.policy_gate.executable,
    )


def build_request(
    state: ScanState, *, target_name: str, now: datetime, ttl_hours: float
) -> ApprovalRequest:
    gate = state.policy_gate
    require(gate, "gate")
    return ApprovalRequest(
        scan_id=state.scan_id,
        target_id=gate.target_id,
        target_name=target_name,
        authorization_id=gate.authorization_id,
        plan_sha256=state_plan_sha256(state),
        test_refs=[t.ref for t in gate.executable],
        counts_by_priority=dict(Counter(t.priority for t in gate.executable)),
        categories=sorted({t.category.code for t in gate.executable}),
        endpoints=sorted({t.endpoint_ref for t in gate.executable}),
        requested_at=now,
        expires_at=now + timedelta(hours=ttl_hours),
    )


def validate_decision(request: ApprovalRequest, decision: ApprovalDecision) -> None:
    if decision.scan_id != request.scan_id:
        raise ExecutionNotAuthorizedError("approval belongs to a different scan")
    # Every agent key plus generic machine names (a test keeps AGENT_IDENTITIES in sync).
    if decision.approver.strip().lower() in AGENT_IDENTITIES:
        raise ExecutionNotAuthorizedError("approvals must come from a human approver, not an agent")
    if decision.plan_sha256 != request.plan_sha256:
        raise ExecutionNotAuthorizedError(
            "the approval does not match the plan that was submitted for approval"
        )


def verify_execution(
    state: ScanState,
    *,
    request: ApprovalRequest | None,
    decision: ApprovalDecision | None,
    policy: SecurityPolicy,
    now: datetime,
) -> list[TestCaseSpec]:
    """Return the exact approved tests, or raise ExecutionNotAuthorizedError."""
    if request is None:
        raise ExecutionNotAuthorizedError("no approval was requested for this campaign")
    if decision is None:
        raise ExecutionNotAuthorizedError("human approval is required before execution")
    validate_decision(request, decision)
    if decision.decision != "approved":
        raise ExecutionNotAuthorizedError(f"the campaign was rejected by {decision.approver}")
    if now >= request.expires_at:
        raise ExecutionNotAuthorizedError("the approval request has expired; re-approval required")
    current = state_plan_sha256(state)
    if current != decision.plan_sha256:
        raise ExecutionNotAuthorizedError(
            "the plan changed after approval (content hash mismatch); re-approval required"
        )
    _auth, inactive = policy.current_authorization()
    if inactive:
        raise ExecutionNotAuthorizedError(f"target authorization is no longer valid: {inactive}")
    require(state.policy_gate, "policy_gate")
    blocked = []
    for test in state.policy_gate.executable:
        verdict = policy.check(target_id=state.policy_gate.target_id, test=test)
        if not verdict.allowed:
            blocked.append(f"{test.ref}: {', '.join(v.rule_id for v in verdict.violations)}")
    if blocked:
        raise ExecutionNotAuthorizedError(
            "the security policy no longer allows approved tests: " + "; ".join(blocked)
        )
    return list(state.policy_gate.executable)
