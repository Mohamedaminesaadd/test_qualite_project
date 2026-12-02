"""Unit tests are hermetic: no real .env, no inherited OLLAMA_* variables, no Ollama server."""

from __future__ import annotations

import os
from collections.abc import Callable
from typing import Any

import pytest

from aisec_worker.config import OllamaSettings, Settings, load_settings

_PREFIXES = ("OLLAMA_", "LOG_", "APP_ENV", "LLM_PROVIDER", "GUARDRAIL_", "AGENT_MAX")


@pytest.fixture(autouse=True)
def hermetic_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Any) -> None:
    for key in list(os.environ):
        if key.startswith(_PREFIXES):
            monkeypatch.delenv(key, raising=False)
    monkeypatch.chdir(tmp_path)  # no .env in an empty temp dir


@pytest.fixture
def make_settings() -> Callable[..., Settings]:
    def _make(model: str = "test-model:1b", **ollama: Any) -> Settings:
        return load_settings(ollama=OllamaSettings(model=model, **ollama))

    return _make


@pytest.fixture
def tool_context():  # type: ignore[no-untyped-def]
    from support.builders import make_tool_context

    return make_tool_context()
