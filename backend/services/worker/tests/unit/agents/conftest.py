"""Agent unit tests: real CrewAI execution driven by a scripted LLM (no Ollama)."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest

from aisec_worker.agents.base import AgentRunner
from aisec_worker.catalogue import SafeTestingCatalogue, load_catalogue
from aisec_worker.config import Settings
from aisec_worker.llm.factory import LLMFactory
from support.fake_llm import ScriptedLLM, ScriptedProvider


@pytest.fixture
def llm() -> ScriptedLLM:
    return ScriptedLLM(model="scripted:test")


@pytest.fixture
def make_runner(
    llm: ScriptedLLM, make_settings: Callable[..., Settings]
) -> Callable[..., AgentRunner]:
    def _make(script: list[Any], **settings: Any) -> AgentRunner:
        llm.script = list(script)
        llm.calls = []
        base = make_settings(model="scripted:test")
        if settings:
            base = base.model_copy(update=settings)
        factory = LLMFactory(ScriptedProvider(llm), default_model="scripted:test")
        return AgentRunner(base, factory)

    return _make


@pytest.fixture(scope="session")
def catalogue() -> SafeTestingCatalogue:
    return load_catalogue()
