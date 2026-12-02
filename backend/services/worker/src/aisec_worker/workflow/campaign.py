"""SecurityTestingCampaign: the orchestrated seven-agent workflow, end to end.

    campaign.plan()                     steps 1-5 -> AWAITING_APPROVAL (nothing executed)
    campaign.approve(approver=..., ...) human decision, bound to the plan hash
    campaign.execute()                  steps 6-8 -> COMPLETED (only after approval)

State is persisted after every stage (``CampaignStore``), so planning,
approval and execution may happen in different processes, hours apart.
"""

from __future__ import annotations

import structlog

from aisec_worker.errors import ExecutionNotAuthorizedError
from aisec_worker.logging_setup import get_logger
from aisec_worker.workflow.approval import validate_decision
from aisec_worker.workflow.base import CampaignDeps
from aisec_worker.workflow.contracts import ApprovalDecision, ScanPhase, ScanState
from aisec_worker.workflow.execution import ExecutionFlow
from aisec_worker.workflow.planning import PlanningFlow

log = get_logger("aisec.campaign")


class SecurityTestingCampaign:
    def __init__(self, deps: CampaignDeps) -> None:
        self.deps = deps
        self.scan_id = deps.scope.scan_id

    def state(self) -> ScanState | None:
        return self.deps.store.load_state(self.scan_id)

    def plan(self) -> ScanState:
        """Run steps 1-5. Ends awaiting human approval (or with nothing to execute)."""
        existing = self.state()
        if existing is not None and existing.phase not in (ScanPhase.CREATED, ScanPhase.FAILED):
            raise ExecutionNotAuthorizedError(
                f"campaign {self.scan_id} already planned ({existing.phase.value}); "
                "use a new scan id"
            )
        with structlog.contextvars.bound_contextvars(scan_id=self.scan_id):
            log.info("campaign.planning_started", target=self.deps.scope.target.target_id)
            flow = PlanningFlow(self.deps)
            try:
                flow.kickoff(inputs={"scan_id": self.scan_id})
            finally:
                result = _plain(flow.state)
                self.deps.store.save_state(result)
            log.info("campaign.planning_finished", phase=result.phase.value)
            return result

    def approve(
        self,
        *,
        approver: str,
        plan_sha256: str,
        approve: bool = True,
        comment: str = "",
    ) -> ApprovalDecision:
        """Record a HUMAN decision about exactly the plan that was submitted (by its hash)."""
        state = self.state()
        request = self.deps.store.load_request(self.scan_id)
        if state is None or request is None or state.phase is not ScanPhase.AWAITING_APPROVAL:
            raise ExecutionNotAuthorizedError(f"campaign {self.scan_id} is not awaiting approval")
        decision = ApprovalDecision(
            scan_id=self.scan_id,
            plan_sha256=plan_sha256,
            decision="approved" if approve else "rejected",
            approver=approver,
            decided_at=self.deps.clock(),
            comment=comment,
        )
        validate_decision(request, decision)
        self.deps.store.save_decision(decision)
        if not approve:
            state.phase = ScanPhase.REJECTED
            state.approval = decision
            self.deps.store.save_state(state)
        log.info(
            "campaign.approval_recorded",
            scan_id=self.scan_id,
            decision=decision.decision,
            approver=approver,
            plan=plan_sha256[:12],
        )
        return decision

    def execute(self) -> ScanState:
        """Run steps 6-8; the first step refuses unless a valid human approval exists."""
        state = self.state()
        if state is None:
            raise ExecutionNotAuthorizedError(f"campaign {self.scan_id} has not been planned")
        decision = self.deps.store.load_decision(self.scan_id)
        if state.phase is ScanPhase.AWAITING_APPROVAL and decision is None:
            # A premature request is refused without touching the pending campaign.
            log.warning(
                "campaign.execution_refused", scan_id=self.scan_id, reason="no approval yet"
            )
            raise ExecutionNotAuthorizedError("human approval is required before execution")
        if state.phase is ScanPhase.REJECTED:
            log.warning("campaign.execution_refused", scan_id=self.scan_id, reason="rejected")
            raise ExecutionNotAuthorizedError(f"campaign {self.scan_id} was rejected by a human")
        with structlog.contextvars.bound_contextvars(scan_id=self.scan_id):
            log.info("campaign.execution_started")
            flow = ExecutionFlow(self.deps)
            try:
                flow.kickoff(inputs=state.model_dump(mode="json"))
            finally:
                result = _plain(flow.state)
                self.deps.store.save_state(result)
            log.info("campaign.execution_finished", phase=result.phase.value)
            return result


def _plain(state: ScanState) -> ScanState:
    """CrewAI substitutes a subclass of the state model; hand callers the plain model."""
    return ScanState.model_validate(state.model_dump())
