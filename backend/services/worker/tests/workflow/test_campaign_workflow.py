"""Complete seven-agent workflow (offline): real CrewAI Flows and crews, mock brain, mock lab.

These are integration tests of the whole campaign: planning (steps 1-5), the
human approval gate, execution against the isolated simulated testing service
(steps 6-8), failure handling, retry limits and scan-id propagation. No model
server and no real target are involved.
"""

from __future__ import annotations

import pytest
import structlog

from aisec_worker.errors import ExecutionNotAuthorizedError
from aisec_worker.workflow.base import StageFailedError
from aisec_worker.workflow.contracts import (
    ApprovalRequest,
    PolicyGateResult,
    ScanPhase,
    SecurityAssessmentReport,
    SecurityFindings,
    SecurityRiskAssessment,
    TestExecutionResults,
    TestScenarioCollection,
    ValidatedTestCollection,
)
from aisec_worker.workflow.stages import STAGES
from aisec_worker.workflow.store import FileCampaignStore
from support.mock_brain import MockCrewBrain

PLANNING_STAGES = [s.name for s in STAGES if s.flow == "planning"]
EXECUTION_STAGES = [s.name for s in STAGES if s.flow == "execution"]


def test_complete_workflow_produces_every_typed_artifact(make_harness) -> None:
    h = make_harness()

    planned = h.plan()
    assert planned.phase is ScanPhase.AWAITING_APPROVAL
    assert [s.stage for s in planned.stages] == PLANNING_STAGES
    assert all(s.status == "completed" for s in planned.stages)
    assert h.services == [] and h.deps.evidence_provider.collected == []  # nothing executed

    h.approve()
    done = h.campaign.execute()

    assert done.phase is ScanPhase.COMPLETED
    assert [s.stage for s in done.stages] == PLANNING_STAGES + EXECUTION_STAGES
    # Steps 1-8 produced their typed outputs, all carrying the scan id.
    assert len(done.inventory.endpoints) == 5  # step 1: APIInventory
    artifacts = {
        SecurityRiskAssessment: done.risk_assessment,  # step 2
        TestScenarioCollection: done.scenarios,  # step 3
        ValidatedTestCollection: done.validated,  # step 4
        PolicyGateResult: done.policy_gate,  # step 5
        ApprovalRequest: done.approval_request,
        TestExecutionResults: done.execution,  # step 6
        SecurityFindings: done.findings,  # step 7
        SecurityAssessmentReport: done.report,  # step 8
    }
    for model, artifact in artifacts.items():
        assert isinstance(artifact, model)
        assert artifact.scan_id == "scan-wf-001"
    # The planted weaknesses of the mock API are found and confirmed by evidence.
    confirmed = {(v.finding.category.code, v.path) for v in done.findings.findings
                 if v.finding.classification == "confirmed"}  # fmt: skip
    assert ("API1:2023", "/api/members/{memberId}") in confirmed
    assert done.execution.simulated is True and done.execution.used_agent is True
    assert "### F" in done.report.markdown and "scan-wf-001" in done.report.markdown
    # The persisted state is the returned state.
    assert h.deps.store.load_state("scan-wf-001") == done


def test_typed_context_flows_between_dependent_steps(make_harness) -> None:
    h = make_harness()
    state = h.plan()
    inventory_refs = {e.ref for e in state.inventory.endpoints}
    assert {r.endpoint_ref for r in state.risk_assessment.risks} <= inventory_refs
    assert {t.endpoint_ref for t in state.scenarios.test_cases} <= set(
        state.scenarios.endpoints_selected
    )
    assert {d.test_ref for d in state.validated.decisions} == {
        t.ref for t in state.scenarios.test_cases
    }
    assert {t.ref for t in state.policy_gate.executable} <= {
        t.ref for t in state.validated.approved
    }
    assert state.approval_request.test_refs == [t.ref for t in state.policy_gate.executable]


# -- human approval and execution permissions -------------------------------------------------


def test_execution_requires_human_approval(make_harness) -> None:
    h = make_harness()
    h.plan()
    with pytest.raises(ExecutionNotAuthorizedError, match="human approval is required"):
        h.campaign.execute()
    assert h.services == []  # the execution service was never even created
    state = h.campaign.state()
    assert state.phase is ScanPhase.AWAITING_APPROVAL  # a premature request changes nothing
    assert state.stage("execution_authorization") is None
    h.approve()  # the human can still approve afterwards
    assert h.campaign.execute().phase is ScanPhase.COMPLETED


def test_rejected_campaign_never_executes(make_harness) -> None:
    h = make_harness()
    h.plan()
    h.approve(approve=False, comment="not during exam week")
    assert h.campaign.state().phase is ScanPhase.REJECTED
    with pytest.raises(ExecutionNotAuthorizedError, match="rejected"):
        h.campaign.execute()
    assert h.services == []


def test_approval_must_match_the_submitted_plan(make_harness) -> None:
    h = make_harness()
    h.plan()
    with pytest.raises(ExecutionNotAuthorizedError, match="does not match the plan"):
        h.approve(plan_sha256="0" * 64)


@pytest.mark.parametrize("identity", ["executor", "payload_validator", "llm", "system"])
def test_agents_cannot_approve(make_harness, identity) -> None:
    h = make_harness()
    h.plan()
    with pytest.raises(ExecutionNotAuthorizedError, match="human approver"):
        h.approve(approver=identity)


def test_plan_tampered_after_approval_is_refused(make_harness) -> None:
    h = make_harness()
    h.plan()
    h.approve()
    state = h.campaign.state()
    tampered = state.policy_gate.executable[0].model_copy(
        update={"rationale": "edited after approval"}
    )
    state.policy_gate.executable[0] = tampered
    h.deps.store.save_state(state)
    with pytest.raises(ExecutionNotAuthorizedError, match="plan changed after approval"):
        h.campaign.execute()
    assert h.services == []


def test_authorization_revoked_after_approval_blocks_execution(make_harness) -> None:
    h = make_harness()
    h.plan()
    h.approve()
    h.authorizations.replace(h.deps.scope.authorization.model_copy(update={"status": "revoked"}))
    with pytest.raises(ExecutionNotAuthorizedError, match="no longer valid"):
        h.campaign.execute()
    assert h.services == []


def test_expired_approval_requires_reapproval(make_harness) -> None:
    h = make_harness(approval_ttl_hours=1)
    h.plan()
    h.approve()
    h.advance(hours=2)
    with pytest.raises(ExecutionNotAuthorizedError, match="expired"):
        h.campaign.execute()


def test_execution_service_only_receives_the_approved_tests(make_harness) -> None:
    h = make_harness()
    planned = h.plan()
    h.approve()
    done = h.campaign.execute()
    (service,) = h.services
    expected: dict[str, int] = {}
    for test in planned.policy_gate.executable:
        expected[test.priority] = expected.get(test.priority, 0) + 1
    assert service.approved == expected  # counts only, fixed by the approved plan
    assert set(done.execution.executed_refs) <= {t.ref for t in planned.policy_gate.executable}
    tool_names = {c["tool"] for c in done.execution.tool_calls}
    assert tool_names <= {
        "get_execution_status",
        "execute_next_batch",
        "retry_failed",
        "pause_execution",
    }


def test_validator_rejections_never_reach_execution(make_harness) -> None:
    h = make_harness(brain=MockCrewBrain(reject_refs={"TC01", "TC03"}))
    state = h.plan()
    assert set(state.validated.refs("rejected")) == {"TC01", "TC03"}
    assert not {"TC01", "TC03"} & {t.ref for t in state.policy_gate.executable}
    assert not {"TC01", "TC03"} & set(state.approval_request.test_refs)


def test_nothing_to_execute_needs_no_approval_and_cannot_run(make_harness) -> None:
    h = make_harness(brain=MockCrewBrain(reject_refs={f"TC{i:02d}" for i in range(1, 30)}))
    state = h.plan()
    assert state.phase is ScanPhase.NOTHING_TO_EXECUTE and state.approval_request is None
    with pytest.raises(ExecutionNotAuthorizedError):
        h.campaign.execute()


# -- failures and retry limits ----------------------------------------------------------------


def test_transient_agent_failure_is_retried_within_the_limit(make_harness) -> None:
    # 3 non-JSON answers exhaust one attempt (1 try + 2 guardrail retries); attempt 2 succeeds.
    h = make_harness(brain=MockCrewBrain(garbage={"Security Test Designer": 3}))
    state = h.plan()
    assert state.phase is ScanPhase.AWAITING_APPROVAL
    assert state.stage("test_design").attempts == 2


def test_retry_limit_exhausted_fails_the_campaign_and_is_recorded(make_harness) -> None:
    h = make_harness(
        brain=MockCrewBrain(garbage={"API Security Specialist": 99}), stage_max_attempts=2
    )
    with pytest.raises(StageFailedError, match="1/1 analysis batches failed"):
        h.plan()
    state = h.campaign.state()
    assert state.phase is ScanPhase.FAILED
    record = state.stage("risk_analysis")
    assert record.status == "failed" and record.error_code == "stage_failed"
    assert h.brain.seen["API Security Specialist"] == 6  # 2 attempts x (1 + 2 guardrail retries)
    assert state.inventory is not None  # earlier stages' results are preserved


def test_executor_agent_failure_falls_back_to_the_deterministic_runner(make_harness) -> None:
    h = make_harness(brain=MockCrewBrain(garbage={"Authorized Test Operator": 99}))
    h.plan()
    h.approve()
    done = h.campaign.execute()
    assert done.phase is ScanPhase.COMPLETED
    assert done.execution.used_agent is False
    assert "deterministic runner" in done.execution.fallback_reason
    assert done.execution.status.executed == len(done.policy_gate.executable)


def test_one_failed_endpoint_analysis_is_tolerated(make_harness) -> None:
    # The first endpoint's analysis fails on both attempts (2 x 3 garbage answers); 1/3 <= 34 %.
    h = make_harness(brain=MockCrewBrain(garbage={"Security Findings Analyst": 6}))
    h.plan()
    h.approve()
    done = h.campaign.execute()
    assert done.phase is ScanPhase.COMPLETED
    assert len(done.findings.failed_endpoints) == 1
    assert done.findings.analyzed_endpoints
    assert "1/3 endpoint analyses failed" in done.stage("result_analysis").note


# -- scan identifiers, logging, persistence, graph -------------------------------------------


def test_scan_id_is_preserved_in_every_execution_log(make_harness) -> None:
    h = make_harness(scan_id="scan-log-042")
    with structlog.testing.capture_logs(
        processors=[structlog.contextvars.merge_contextvars]
    ) as logs:
        h.plan()
    workflow = [
        e
        for e in logs
        if str(e.get("event", "")).startswith(("workflow.", "task.", "run.", "guardrail."))
    ]
    assert workflow and all(e.get("scan_id") == "scan-log-042" for e in workflow)
    stages = {e["stage"] for e in workflow if e["event"] == "workflow.stage_completed"}
    assert stages == set(PLANNING_STAGES)


def test_campaign_survives_process_boundaries(make_harness, tmp_path) -> None:
    store = FileCampaignStore(tmp_path / "campaigns")
    make_harness(store=store).plan()  # process 1: plan
    approver = make_harness(store=store)  # process 2: a human approves
    approver.approve(approver="bob.secops")
    executor = make_harness(store=store)  # process 3: execute
    done = executor.campaign.execute()
    assert done.phase is ScanPhase.COMPLETED
    assert (tmp_path / "campaigns" / "scan-wf-001" / "approval_decision.json").exists()
    assert done.approval.approver == "bob.secops"


def test_a_campaign_cannot_be_planned_twice(make_harness) -> None:
    h = make_harness()
    h.plan()
    with pytest.raises(ExecutionNotAuthorizedError, match="already planned"):
        h.plan()


def test_gate_failures_are_recorded_on_the_campaign(make_harness) -> None:
    h = make_harness()
    h.plan()
    h.approve()
    h.authorizations.replace(h.deps.scope.authorization.model_copy(update={"status": "revoked"}))
    with pytest.raises(ExecutionNotAuthorizedError):
        h.campaign.execute()
    state = h.campaign.state()
    assert state.phase is ScanPhase.FAILED
    assert state.stage("execution_authorization").error_code == "execution_not_authorized"
