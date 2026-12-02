"""Health checks against a fake Ollama API (httpx.MockTransport) and a real closed port."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

import httpx
import pytest

from aisec_worker.config import OllamaSettings
from aisec_worker.errors import LLMConnectionError, ModelNotAvailableError
from aisec_worker.llm.base import HealthStatus
from aisec_worker.llm.ollama import OllamaClient, OllamaProvider, derived_model_name

BASE = "http://localhost:11434"


class FakeOllama:
    """Routes for the native Ollama API with tweakable state."""

    def __init__(self) -> None:
        self.models: list[dict[str, Any]] = [
            {
                "name": "qwen2.5:14b",
                "digest": "7cdf5a0187d5" + "0" * 52,
                "size": 8_988_124_069,
                "details": {"parameter_size": "14.8B", "quantization_level": "Q4_K_M"},
            }
        ]
        self.parameters: str | None = "num_ctx                        8192"
        self.capabilities: list[str] = ["completion", "tools"]
        self.running: list[dict[str, Any]] = []
        self.version_status = 200
        self.raise_on: dict[str, Exception] = {}
        self.created: list[dict[str, Any]] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path in self.raise_on:
            raise self.raise_on[path]
        if path == "/api/version":
            return httpx.Response(self.version_status, json={"version": "0.16.2"})
        if path == "/api/tags":
            return httpx.Response(200, json={"models": self.models})
        if path == "/api/ps":
            return httpx.Response(200, json={"models": self.running})
        if path == "/api/show":
            body: dict[str, Any] = {
                "capabilities": self.capabilities,
                "model_info": {"qwen2.context_length": 32768},
            }
            if self.parameters is not None:
                body["parameters"] = self.parameters
            return httpx.Response(200, json=body)
        if path == "/api/generate":
            return httpx.Response(
                200,
                json={
                    "response": "OK",
                    "eval_count": 2,
                    "eval_duration": 400_000_000,
                    "load_duration": 1_000_000_000,
                },
            )
        if path == "/api/create":
            self.created.append(json.loads(request.content))
            return httpx.Response(200, json={"status": "success"})
        return httpx.Response(404, json={"error": "not found"})


@pytest.fixture
def fake() -> FakeOllama:
    return FakeOllama()


@pytest.fixture
def provider_for(fake: FakeOllama) -> Callable[..., OllamaProvider]:
    def _make(**settings: Any) -> OllamaProvider:
        s = OllamaSettings(model=settings.pop("model", "qwen2.5:14b"), base_url=BASE, **settings)
        http = httpx.Client(transport=httpx.MockTransport(fake.handler))
        return OllamaProvider(s, client=OllamaClient(BASE, http_client=http))

    return _make


def _check(report: Any, name: str) -> Any:
    return next(c for c in report.checks if c.name == name)


def test_healthy_when_model_installed_with_enough_context(
    provider_for: Callable[..., OllamaProvider],
) -> None:
    report = provider_for().health_check("qwen2.5:14b")
    assert report.status is HealthStatus.HEALTHY
    assert [c.name for c in report.checks] == [
        "reachable",
        "model_available",
        "capabilities",
        "context_window",
    ]
    assert all(c.ok for c in report.checks)
    assert _check(report, "context_window").data["effective"] == 8192


def test_implicit_latest_tag_matches(
    fake: FakeOllama, provider_for: Callable[..., OllamaProvider]
) -> None:
    fake.models[0]["name"] = "llama3.1:latest"
    assert provider_for().health_check("llama3.1").status is HealthStatus.HEALTHY


def test_missing_model_is_unhealthy_and_lists_installed(
    provider_for: Callable[..., OllamaProvider],
) -> None:
    report = provider_for().health_check("mistral:7b")
    assert report.status is HealthStatus.UNHEALTHY
    check = _check(report, "model_available")
    assert not check.ok
    assert "qwen2.5:14b" in check.detail
    assert check.data["installed"] == ["qwen2.5:14b"]


def test_small_context_is_degraded_with_fix_hint(
    fake: FakeOllama, provider_for: Callable[..., OllamaProvider]
) -> None:
    fake.parameters = None  # base model without num_ctx -> server default 4096
    report = provider_for().health_check("qwen2.5:14b")
    assert report.status is HealthStatus.DEGRADED
    check = _check(report, "context_window")
    assert not check.ok
    assert check.data["effective"] == 4096
    assert "provision-model" in check.detail


def test_loaded_model_context_from_ps_is_authoritative(
    fake: FakeOllama, provider_for: Callable[..., OllamaProvider]
) -> None:
    fake.parameters = None
    fake.running = [{"name": "qwen2.5:14b", "context_length": 16384}]  # e.g. OLLAMA_CONTEXT_LENGTH
    report = provider_for().health_check("qwen2.5:14b")
    assert report.status is HealthStatus.HEALTHY
    assert _check(report, "context_window").data["source"].startswith("loaded model")


def test_missing_tool_capability_is_degraded(
    fake: FakeOllama, provider_for: Callable[..., OllamaProvider]
) -> None:
    fake.capabilities = ["completion"]
    report = provider_for().health_check("qwen2.5:14b")
    assert report.status is HealthStatus.DEGRADED
    assert not _check(report, "capabilities").ok


def test_embedding_only_model_is_unhealthy(
    fake: FakeOllama, provider_for: Callable[..., OllamaProvider]
) -> None:
    fake.capabilities = ["embedding"]
    assert provider_for().health_check("qwen2.5:14b").status is HealthStatus.UNHEALTHY


def test_deep_check_runs_inference_probe(provider_for: Callable[..., OllamaProvider]) -> None:
    report = provider_for().health_check("qwen2.5:14b", deep=True)
    probe = _check(report, "inference")
    assert probe.ok
    assert probe.data["tokens_per_s"] == 5.0


def test_server_error_is_unhealthy(
    fake: FakeOllama, provider_for: Callable[..., OllamaProvider]
) -> None:
    fake.version_status = 500
    report = provider_for().health_check("qwen2.5:14b")
    assert report.status is HealthStatus.UNHEALTHY
    assert len(report.checks) == 1


def test_timeout_is_reported(fake: FakeOllama, provider_for: Callable[..., OllamaProvider]) -> None:
    fake.raise_on["/api/version"] = httpx.ReadTimeout("slow")
    report = provider_for().health_check("qwen2.5:14b")
    assert report.status is HealthStatus.UNHEALTHY
    assert "did not respond" in _check(report, "reachable").detail


def test_real_connection_refused_is_unhealthy(closed_port_url: str) -> None:
    provider = OllamaProvider(OllamaSettings(model="qwen2.5:14b", base_url=closed_port_url))
    report = provider.health_check("qwen2.5:14b")
    assert report.status is HealthStatus.UNHEALTHY
    assert "Connection refused" in _check(report, "reachable").detail


def test_client_raises_typed_connection_error(closed_port_url: str) -> None:
    with pytest.raises(LLMConnectionError):
        OllamaClient(closed_port_url).version()


def test_provision_model_posts_num_ctx(
    fake: FakeOllama, provider_for: Callable[..., OllamaProvider]
) -> None:
    provider_for().provision_model(base="qwen2.5:14b", name="aisec-qwen2.5:14b-ctx8k", num_ctx=8192)
    assert fake.created == [
        {
            "model": "aisec-qwen2.5:14b-ctx8k",
            "from": "qwen2.5:14b",
            "parameters": {"num_ctx": 8192},
            "stream": False,
        }
    ]


def test_provision_model_requires_installed_base(
    provider_for: Callable[..., OllamaProvider],
) -> None:
    with pytest.raises(ModelNotAvailableError, match="not installed"):
        provider_for().provision_model(
            base="mistral:7b", name="aisec-mistral:7b-ctx8k", num_ctx=8192
        )


@pytest.mark.parametrize(
    ("base", "ctx", "expected"),
    [
        ("qwen2.5:14b", 8192, "aisec-qwen2.5:14b-ctx8k"),
        ("llama3.1", 16384, "aisec-llama3.1:latest-ctx16k"),
        ("library/mistral:7b", 6000, "aisec-mistral:7b-ctx6000"),
    ],
)
def test_derived_model_name(base: str, ctx: int, expected: str) -> None:
    assert derived_model_name(base, ctx) == expected
