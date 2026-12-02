"""Ollama availability, model availability, configuration and error handling (live)."""

from __future__ import annotations

import pytest

from aisec_worker.config import Settings
from aisec_worker.crews.endpoint_review.service import load_endpoint, run_endpoint_analysis
from aisec_worker.errors import ModelNotAvailableError
from aisec_worker.llm.base import HealthReport, HealthStatus
from aisec_worker.llm.ollama import OllamaProvider

pytestmark = pytest.mark.integration


@pytest.fixture(scope="module")
def report(live_settings: Settings) -> HealthReport:
    provider = OllamaProvider(live_settings.ollama)
    try:
        return provider.health_check(live_settings.ollama.model, deep=True)
    finally:
        provider.close()


def _check(report: HealthReport, name: str):  # type: ignore[no-untyped-def]
    return next(c for c in report.checks if c.name == name)


def test_ollama_is_available(report: HealthReport) -> None:
    check = _check(report, "reachable")
    assert check.ok, check.detail
    assert check.data["version"]


def test_configured_model_is_available(report: HealthReport, live_settings: Settings) -> None:
    check = _check(report, "model_available")
    assert check.ok, check.detail
    assert report.model == live_settings.ollama.model


def test_model_can_complete_text(report: HealthReport) -> None:
    caps = _check(report, "capabilities")
    assert "completion" in caps.data["capabilities"], caps.detail


def test_model_context_window_meets_configuration(report: HealthReport) -> None:
    check = _check(report, "context_window")
    assert check.ok, check.detail


@pytest.mark.timeout(600)
def test_inference_probe_answers(report: HealthReport) -> None:
    check = _check(report, "inference")
    assert check.ok, check.detail
    assert report.status is HealthStatus.HEALTHY, [c.detail for c in report.failed()]


def test_missing_model_is_reported_by_preflight(live_settings: Settings) -> None:
    settings = live_settings.model_copy(
        update={"ollama": live_settings.ollama.model_copy(update={"model": "aisec-missing:0b"})}
    )
    with pytest.raises(ModelNotAvailableError, match="not installed"):
        run_endpoint_analysis(load_endpoint(), settings)


def test_missing_model_is_mapped_during_real_kickoff(live_settings: Settings) -> None:
    """Without preflight, Ollama's 404 travels through CrewAI and is still classified."""
    settings = live_settings.model_copy(
        update={"ollama": live_settings.ollama.model_copy(update={"model": "aisec-missing:0b"})}
    )
    with pytest.raises(ModelNotAvailableError):
        run_endpoint_analysis(load_endpoint(), settings, preflight=False)
