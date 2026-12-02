"""Live: the complete seven-agent workflow on the mock API with the local Ollama model.

Execution is simulated (mock lab); the agents, guardrails, policy gate, approval gate
and flows are real. Slow on CPU (~20-40 minutes).
"""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from aisec_worker.agents.base import AgentRunner
from aisec_worker.catalogue import load_catalogue
from aisec_worker.config import Settings
from aisec_worker.demo.mock_lab import mock_evidence_provider, mock_scope, mock_spec
from aisec_worker.errors import ExecutionNotAuthorizedError
from aisec_worker.execution import SimulatedExecutionService
from aisec_worker.policy import StaticAuthorizationSource
from aisec_worker.workflow.base import CampaignDeps
from aisec_worker.workflow.campaign import SecurityTestingCampaign
from aisec_worker.workflow.contracts import ScanPhase
from aisec_worker.workflow.store import InMemoryCampaignStore

pytestmark = pytest.mark.integration
SCAN = "live-campaign-001"


@pytest.mark.timeout(5400)
def test_complete_workflow_on_mock_api_with_local_model(live_settings: Settings) -> None:
    settings = live_settings.model_copy(
        update={"campaign_max_endpoints": 2, "campaign_tests_per_endpoint": 2}
    )
    scope = mock_scope(SCAN, now=datetime.now(UTC))
    services: list[SimulatedExecutionService] = []

    def factory(sid: str, counts: dict, budget: int) -> SimulatedExecutionService:  # type: ignore[type-arg]
        services.append(
            SimulatedExecutionService(scan_id=sid, approved=dict(counts), budget=max(budget, 1))
        )
        return services[-1]

    runner = AgentRunner(settings)
    campaign = SecurityTestingCampaign(
        CampaignDeps(
            runner=runner,
            catalogue=load_catalogue(),
            scope=scope,
            authorizations=StaticAuthorizationSource(scope.authorization),
            spec=mock_spec(),
            spec_name="mock-library-api.yaml",
            store=InMemoryCampaignStore(),
            execution_service_factory=factory,
            evidence_provider=mock_evidence_provider(),
        )
    )
    try:
        planned = campaign.plan()
        assert planned.phase is ScanPhase.AWAITING_APPROVAL, [
            (s.stage, s.status, s.note) for s in planned.stages
        ]
        with pytest.raises(ExecutionNotAuthorizedError):
            campaign.execute()  # no human decision yet
        assert services == []

        campaign.approve(
            approver="integration.tester", plan_sha256=planned.approval_request.plan_sha256
        )
        done = campaign.execute()

        assert done.phase is ScanPhase.COMPLETED, [
            (s.stage, s.status, s.error) for s in done.stages
        ]
        for artifact in (done.risk_assessment, done.scenarios, done.validated, done.policy_gate,
                         done.execution, done.findings, done.report):  # fmt: skip
            assert artifact is not None and artifact.scan_id == SCAN
        assert len(services) == 1 and done.execution.simulated
        assert done.report.markdown.startswith("# Security assessment")
    finally:
        runner.close()
