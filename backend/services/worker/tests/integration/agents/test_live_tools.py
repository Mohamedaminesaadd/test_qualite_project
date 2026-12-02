"""Live: agents calling their read-only tools through CrewAI + local Ollama."""

from __future__ import annotations

import pytest

from aisec_worker.agents.result_analyzer import analyze_results
from aisec_worker.agents.security_analyst import assess_risks
from aisec_worker.contracts.analysis import SecurityAnalysisInput
from support.builders import analysis_input, endpoint, make_tool_context

pytestmark = pytest.mark.integration


@pytest.mark.timeout(1200)
def test_security_analyst_with_endpoint_analysis_tool(live_runner) -> None:
    ctx = make_tool_context()
    assessment = assess_risks(
        live_runner, SecurityAnalysisInput(endpoints=[endpoint("E02")]), tool_context=ctx
    )
    assert assessment.risks
    assert ctx.call_counts.get("endpoint_analysis", 0) >= 1, "model did not use its tool"


@pytest.mark.timeout(1500)
def test_result_analyzer_with_evidence_and_zap_tools(live_runner) -> None:
    ctx = make_tool_context()
    verified = analyze_results(live_runner, analysis_input(), tool_context=ctx)
    assert {ref for v in verified for ref in v.finding.test_refs} == {"TC01", "TC02"}
    assert sum(ctx.call_counts.values()) >= 1, "model did not use its tools"
