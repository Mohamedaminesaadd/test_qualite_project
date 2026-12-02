"""Typed entry points for the endpoint-review crew."""

from __future__ import annotations

import json
from importlib import resources
from pathlib import Path
from typing import cast

from aisec_worker.config import Settings
from aisec_worker.contracts.endpoint_review import (
    EndpointAnalysis,
    EndpointReviewResult,
    EndpointSpec,
    SecurityEvaluation,
)
from aisec_worker.crews.endpoint_review.crew import AGENT_KEYS, TASK_OUTPUTS, EndpointReviewCrew
from aisec_worker.crews.runner import CrewRunResult, run_crew
from aisec_worker.errors import ConfigurationError
from aisec_worker.llm.factory import LLMFactory


def load_endpoint(path: Path | None = None) -> EndpointSpec:
    """Load an endpoint spec from ``path`` or the bundled Juice Shop-style sample."""
    try:
        if path is None:
            text = resources.files("aisec_worker.demo").joinpath("sample_endpoint.json").read_text()
        else:
            text = path.read_text(encoding="utf-8")
        return EndpointSpec.model_validate(json.loads(text))
    except (OSError, ValueError) as exc:
        raise ConfigurationError(f"Cannot load endpoint specification: {exc}") from exc


def _build(
    settings: Settings, endpoint: EndpointSpec, factory: LLMFactory | None
) -> tuple[EndpointReviewCrew, LLMFactory]:
    factory = factory or LLMFactory.from_settings(settings)
    crew = EndpointReviewCrew(
        factory,
        endpoint,
        guardrail_max_retries=settings.guardrail_max_retries,
        agent_max_iter=settings.agent_max_iter,
    )
    return crew, factory


def review_endpoint(
    endpoint: EndpointSpec,
    settings: Settings,
    *,
    llm_factory: LLMFactory | None = None,
    preflight: bool = True,
) -> EndpointReviewResult:
    """Run both agents and return validated, typed results."""
    review, factory = _build(settings, endpoint, llm_factory)
    try:
        result: CrewRunResult = run_crew(
            review.crew(),
            inputs=review.inputs(),
            expected_outputs=TASK_OUTPUTS,
            llm_factory=factory,
            agent_keys=AGENT_KEYS,
            preflight=preflight,
        )
    finally:
        if llm_factory is None:  # we created it, so we release its HTTP client
            factory.provider.close()
    # run_crew has already verified each output's type and re-validated it from JSON.
    analysis = cast(EndpointAnalysis, result.outputs["analyze_endpoint"])
    evaluation = cast(SecurityEvaluation, result.outputs["evaluate_endpoint"])
    return EndpointReviewResult(
        endpoint=endpoint, analysis=analysis, evaluation=evaluation, run=result.summary()
    )


def run_endpoint_analysis(
    endpoint: EndpointSpec,
    settings: Settings,
    *,
    llm_factory: LLMFactory | None = None,
    preflight: bool = True,
) -> tuple[EndpointAnalysis, CrewRunResult]:
    """Run only the API Analyst (single agent task)."""
    review, factory = _build(settings, endpoint, llm_factory)
    try:
        result = run_crew(
            review.analysis_only_crew(),
            inputs=review.inputs(),
            expected_outputs={"analyze_endpoint": EndpointAnalysis},
            llm_factory=factory,
            agent_keys=["api_analyst"],
            preflight=preflight,
        )
    finally:
        if llm_factory is None:
            factory.provider.close()
    return cast(EndpointAnalysis, result.outputs["analyze_endpoint"]), result
