from __future__ import annotations

import json

import pytest

from aisec_worker.cli import EXIT_CONFIG, EXIT_ERROR, EXIT_LLM, EXIT_OK, main


def test_config_prints_effective_settings(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("OLLAMA_MODEL", "qwen2.5:14b")
    assert main(["config"]) == EXIT_OK
    data = json.loads(capsys.readouterr().out)
    assert data["ollama"]["model"] == "qwen2.5:14b"
    assert data["llm_provider"] == "ollama"


def test_missing_model_is_a_configuration_error(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["demo"]) == EXIT_CONFIG
    assert "OLLAMA_MODEL" in capsys.readouterr().err


def test_cloud_model_is_a_configuration_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OLLAMA_MODEL", "gpt-oss:120b-cloud")
    assert main(["health"]) == EXIT_CONFIG


def test_health_against_closed_port_is_unhealthy(
    monkeypatch: pytest.MonkeyPatch, closed_port_url: str, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("OLLAMA_MODEL", "qwen2.5:14b")
    monkeypatch.setenv("OLLAMA_BASE_URL", closed_port_url)
    assert main(["health", "--json"]) == EXIT_ERROR
    report = json.loads(capsys.readouterr().out)[0]
    assert report["status"] == "unhealthy"
    assert report["checks"][0]["name"] == "reachable"


def test_demo_against_closed_port_exits_with_llm_unavailable(
    monkeypatch: pytest.MonkeyPatch, closed_port_url: str, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("OLLAMA_MODEL", "qwen2.5:14b")
    monkeypatch.setenv("OLLAMA_BASE_URL", closed_port_url)
    assert main(["demo"]) == EXIT_LLM
    assert "llm_unreachable" in capsys.readouterr().err
