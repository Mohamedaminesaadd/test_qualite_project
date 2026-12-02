from __future__ import annotations

import pytest

from aisec_worker.agents.executor import run_executor
from aisec_worker.contracts.execution import ExecutionRequest
from aisec_worker.execution import SimulatedExecutionService

pytestmark = pytest.mark.integration


@pytest.mark.timeout(1200)
def test_executor_agent_drives_execution_service_with_real_tool_calls(live_runner) -> None:
    service = SimulatedExecutionService(scan_id="live-scan-1", approved={"P1": 3, "P2": 2})
    request = ExecutionRequest(
        scan_id="live-scan-1", approved_tests=dict(service.approved), budget=100
    )

    outcome = run_executor(live_runner, service, request)

    batches = [c for c in outcome.tool_calls if c["tool"] == "execute_next_batch"]
    assert batches, "the agent must request execution through its tools"
    assert outcome.summary.tests_executed == outcome.status.executed  # guardrail-verified
    assert outcome.status.executed == 5
