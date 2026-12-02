"""Real agent execution with structured JSON validation (live, slow on CPU)."""

from __future__ import annotations

import json

import pytest

from aisec_worker.config import Settings
from aisec_worker.contracts.endpoint_review import (
    EndpointAnalysis,
    EndpointReviewResult,
    SecurityEvaluation,
)
from aisec_worker.crews.endpoint_review.guardrails import (
    check_endpoint_analysis,
    check_security_evaluation,
)
from aisec_worker.crews.endpoint_review.service import (
    load_endpoint,
    review_endpoint,
    run_endpoint_analysis,
)

pytestmark = pytest.mark.integration

SPEC = load_endpoint()


@pytest.mark.timeout(900)
def test_single_agent_task_returns_valid_structured_json(live_settings: Settings) -> None:
    analysis, run = run_endpoint_analysis(SPEC, live_settings)

    # Structured: a real EndpointAnalysis that survives a strict JSON round trip.
    assert isinstance(analysis, EndpointAnalysis)
    payload = json.loads(analysis.model_dump_json())
    assert EndpointAnalysis.model_validate_json(json.dumps(payload)) == analysis

    # Semantically grounded in the input (the guardrail already enforced this).
    assert check_endpoint_analysis(analysis, SPEC) == []
    assert {p.name for p in analysis.parameters} >= {"id"}

    # Execution was logged and measured.
    assert run.metrics["llm_calls"] >= 1
    assert run.metrics["completion_tokens"] > 0


@pytest.fixture(scope="module")
def review(live_settings: Settings) -> EndpointReviewResult:
    return review_endpoint(SPEC, live_settings)


@pytest.mark.timeout(1800)
def test_two_agent_crew_returns_valid_structured_json(review: EndpointReviewResult) -> None:
    assert isinstance(review.analysis, EndpointAnalysis)
    assert isinstance(review.evaluation, SecurityEvaluation)

    document = json.loads(review.model_dump_json())
    assert set(document) == {"endpoint", "analysis", "evaluation", "run"}
    assert EndpointReviewResult.model_validate(document).evaluation == review.evaluation


@pytest.mark.timeout(1800)
def test_security_evaluation_is_consistent(review: EndpointReviewResult) -> None:
    evaluation = review.evaluation
    assert check_security_evaluation(evaluation, SPEC) == []
    # The sample leaks a password hash and uses a guessable object id: some risk must be found.
    assert len(evaluation.risks) >= 1
    assert 1 <= evaluation.analysis_review.completeness_score <= 5


@pytest.mark.timeout(1800)
def test_run_metadata_is_recorded(review: EndpointReviewResult, live_settings: Settings) -> None:
    run = review.run
    assert run["models"] == [live_settings.ollama.model]
    assert run["tasks_completed"] == 2
    assert run["llm_calls"] >= 2
