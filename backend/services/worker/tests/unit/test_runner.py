from __future__ import annotations

import time
from collections.abc import Callable
from types import SimpleNamespace
from typing import Any

import pytest

from aisec_worker.config import Settings
from aisec_worker.contracts.endpoint_review import EndpointAnalysis
from aisec_worker.crews.endpoint_review.service import (
    load_endpoint,
    review_endpoint,
    run_endpoint_analysis,
)
from aisec_worker.crews.runner import _collect_outputs
from aisec_worker.errors import LLMConnectionError, ModelNotAvailableError, StructuredOutputError
from aisec_worker.llm.base import HealthCheck, HealthReport, HealthStatus, LLMProvider
from aisec_worker.llm.factory import LLMFactory
from aisec_worker.llm.ollama import OllamaProvider


class StubProvider(LLMProvider):
    """Reports a fixed health status and records whether an LLM was ever built."""

    name = "stub"

    def __init__(self, failing_check: str | None, inner: OllamaProvider) -> None:
        self.failing_check = failing_check
        self.inner = inner

    def create_llm(self, model: str, *, temperature: float | None = None) -> Any:
        return self.inner.create_llm(model, temperature=temperature)

    def list_models(self) -> list[str]:
        return []

    def health_check(self, model: str, *, deep: bool = False) -> HealthReport:
        checks = [
            HealthCheck(name="reachable", ok=True, severity=HealthStatus.UNHEALTHY, detail="")
        ]
        if self.failing_check:
            checks.append(
                HealthCheck(
                    name=self.failing_check, ok=False, severity=HealthStatus.UNHEALTHY, detail="x"
                )
            )
        return HealthReport.from_checks(provider="stub", base_url="-", model=model, checks=checks)


@pytest.mark.parametrize(
    ("failing", "error"),
    [("reachable", LLMConnectionError), ("model_available", ModelNotAvailableError)],
)
def test_preflight_fails_fast_with_typed_error(
    make_settings: Callable[..., Settings], failing: str, error: type[Exception]
) -> None:
    settings = make_settings()
    provider = StubProvider(failing, OllamaProvider(settings.ollama))
    factory = LLMFactory(provider, default_model=settings.ollama.model)
    with pytest.raises(error):
        review_endpoint(load_endpoint(), settings, llm_factory=factory)


def test_real_kickoff_against_closed_port_raises_connection_error(
    make_settings: Callable[..., Settings], closed_port_url: str
) -> None:
    """Exercises a real CrewAI kickoff (no preflight) against a port with nothing listening."""
    settings = make_settings(base_url=closed_port_url, max_retries=0, request_timeout_s=5)
    start = time.perf_counter()
    with pytest.raises(LLMConnectionError) as excinfo:
        run_endpoint_analysis(load_endpoint(), settings, preflight=False)
    assert "ollama serve" in excinfo.value.hint
    assert time.perf_counter() - start < 60


def _fake_crew(task_name: str, pydantic: Any, raw: str = "") -> Any:
    output = SimpleNamespace(pydantic=pydantic, raw=raw)
    return SimpleNamespace(tasks=[SimpleNamespace(name=task_name, output=output)])


def test_collect_outputs_rejects_missing_structured_output() -> None:
    crew = _fake_crew("analyze_endpoint", None, raw="I think the endpoint is fine.")
    with pytest.raises(StructuredOutputError, match="did not produce a valid EndpointAnalysis"):
        _collect_outputs(crew, {"analyze_endpoint": EndpointAnalysis})


def test_collect_outputs_rejects_unknown_task() -> None:
    with pytest.raises(StructuredOutputError, match="no task named"):
        _collect_outputs(_fake_crew("other", None), {"analyze_endpoint": EndpointAnalysis})
