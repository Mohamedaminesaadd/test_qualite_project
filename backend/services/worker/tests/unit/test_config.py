from __future__ import annotations

import re
from pathlib import Path

import pytest

from aisec_worker.config import OllamaSettings, load_settings, validate_model_name
from aisec_worker.errors import ConfigurationError


def test_model_is_required_and_error_names_the_variable() -> None:
    with pytest.raises(ConfigurationError) as excinfo:
        load_settings()
    assert "OLLAMA_MODEL" in str(excinfo.value)


def test_values_come_from_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OLLAMA_MODEL", "qwen2.5:14b")
    monkeypatch.setenv("OLLAMA_BASE_URL", "http://localhost:11434/")
    monkeypatch.setenv("OLLAMA_NUM_CTX", "16384")
    monkeypatch.setenv("OLLAMA_AGENT_MODELS", '{"security_analyst": "llama3.1:8b"}')
    monkeypatch.setenv("LOG_FORMAT", "json")

    settings = load_settings()

    assert settings.ollama.model == "qwen2.5:14b"
    assert settings.ollama.base_url == "http://localhost:11434"  # trailing slash normalised
    assert settings.ollama.num_ctx == 16384
    assert settings.ollama.agent_models == {"security_analyst": "llama3.1:8b"}
    assert settings.log_format == "json"


def test_dotenv_file_is_loaded_and_environment_wins(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / ".env").write_text(
        "OLLAMA_MODEL=from-dotenv:1b  # inline comment\nOLLAMA_TEMPERATURE=0.5\n"
    )
    monkeypatch.setenv("OLLAMA_TEMPERATURE", "0.2")

    settings = load_settings()

    assert settings.ollama.model == "from-dotenv:1b"
    assert settings.ollama.temperature == 0.2


@pytest.mark.parametrize(
    "model", ["qwen2.5:14b", "llama3.1", "aisec-qwen2.5:14b-ctx8k", "library/mistral:7b-instruct"]
)
def test_valid_model_names(model: str) -> None:
    assert validate_model_name(model) == model


@pytest.mark.parametrize(
    "model", ["", "Qwen:14b", "../etc/passwd", "model name", "a:b:c", "<configured-model>"]
)
def test_invalid_model_names_rejected(model: str) -> None:
    with pytest.raises(ValueError, match="invalid Ollama model reference"):
        validate_model_name(model)


@pytest.mark.parametrize(
    "model", ["gpt-oss:120b-cloud", "qwen3-coder:cloud", "deepseek-cloud:latest"]
)
def test_ollama_cloud_models_rejected(model: str) -> None:
    with pytest.raises(ValueError, match="cloud model"):
        validate_model_name(model)


def test_agent_model_overrides_are_validated_too() -> None:
    with pytest.raises(ValueError, match="cloud model"):
        OllamaSettings(model="qwen2.5:14b", agent_models={"x": "gpt-oss:120b-cloud"})


@pytest.mark.parametrize(
    "url",
    [
        "http://localhost:11434",
        "http://127.0.0.1:11434",
        "http://[::1]:11434",
        "http://ollama:11434",  # Docker service name
        "http://host.docker.internal:11434",
        "http://192.168.1.20:11434",
        "http://10.0.0.5:11434",
    ],
)
def test_local_endpoints_allowed(url: str) -> None:
    assert OllamaSettings(model="m:1", base_url=url).base_url == url


@pytest.mark.parametrize(
    "url",
    [
        "https://ollama.com",
        "http://8.8.8.8:11434",
        "https://api.openai.com",
        "http://169.254.169.254",
    ],
)
def test_remote_endpoints_rejected_by_default(url: str) -> None:
    with pytest.raises(ValueError, match="not a local or private address"):
        OllamaSettings(model="m:1", base_url=url)


def test_remote_endpoint_requires_explicit_opt_in() -> None:
    settings = OllamaSettings(
        model="m:1", base_url="https://gpu-box.example.org", allow_remote_host=True
    )
    assert settings.base_url == "https://gpu-box.example.org"


@pytest.mark.parametrize(
    ("url", "message"),
    [
        ("http://localhost:11434/v1", "without the /v1 suffix"),
        ("http://user:pw@localhost:11434", "must not contain credentials"),
        ("ftp://localhost:11434", "must be an http(s) URL"),
    ],
)
def test_malformed_base_urls_rejected(url: str, message: str) -> None:
    with pytest.raises(ValueError, match=re.escape(message)):
        OllamaSettings(model="m:1", base_url=url)


def test_unsupported_provider_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OLLAMA_MODEL", "m:1")
    monkeypatch.setenv("LLM_PROVIDER", "openai")
    with pytest.raises(ConfigurationError, match="LLM_PROVIDER"):
        load_settings()


def test_privacy_defaults_are_applied_before_crewai_import() -> None:
    import os

    assert os.environ["OTEL_SDK_DISABLED"] == "true"
    assert os.environ["CREWAI_DISABLE_TELEMETRY"] == "true"
    assert os.environ["CREWAI_TRACING_ENABLED"] == "false"
