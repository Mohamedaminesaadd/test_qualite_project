from __future__ import annotations

from collections.abc import Callable

import pytest

from aisec_worker.config import Settings
from aisec_worker.errors import ConfigurationError
from aisec_worker.llm.factory import LLMFactory, create_provider
from aisec_worker.llm.ollama import OllamaProvider


def test_create_llm_uses_crewai_native_ollama_route(make_settings: Callable[..., Settings]) -> None:
    """Guards the routing this package relies on (see README, "Why no LiteLLM").

    If a CrewAI upgrade starts routing ``ollama/`` through LiteLLM again, the
    num_ctx / structured-output assumptions must be re-verified: this test fails.
    """
    settings = make_settings(model="qwen2.5:14b", num_ctx=8192, temperature=0.1, seed=7)
    llm = OllamaProvider(settings.ollama).create_llm("qwen2.5:14b")

    assert type(llm).__name__ == "OpenAICompatibleCompletion"
    assert llm.model == "qwen2.5:14b"
    assert llm.base_url == "http://localhost:11434/v1"
    assert llm.temperature == 0.1
    assert llm.seed == 7
    assert llm.context_window_size == 8192
    assert llm.max_tokens == settings.ollama.max_tokens
    assert llm.timeout == settings.ollama.request_timeout_s


def test_create_llm_rejects_cloud_models(make_settings: Callable[..., Settings]) -> None:
    provider = OllamaProvider(make_settings().ollama)
    with pytest.raises(ValueError, match="cloud model"):
        provider.create_llm("gpt-oss:120b-cloud")


def test_factory_resolves_models_per_agent_without_hardcoding(
    make_settings: Callable[..., Settings],
) -> None:
    settings = make_settings(model="small:1b", agent_models={"security_analyst": "large:14b"})
    factory = LLMFactory.from_settings(settings)

    assert factory.model_for("api_analyst") == "small:1b"
    assert factory.model_for("security_analyst") == "large:14b"
    assert factory.for_agent("api_analyst").model == "small:1b"
    assert factory.for_agent("security_analyst").model == "large:14b"
    assert factory.models_in_use(["api_analyst", "security_analyst"]) == ["large:14b", "small:1b"]


def test_factory_shares_one_llm_per_model(make_settings: Callable[..., Settings]) -> None:
    factory = LLMFactory.from_settings(make_settings(model="small:1b"))
    assert factory.for_agent("api_analyst") is factory.for_agent("security_analyst")


def test_unknown_provider_is_a_configuration_error(make_settings: Callable[..., Settings]) -> None:
    settings = make_settings().model_copy(update={"llm_provider": "does-not-exist"})
    with pytest.raises(ConfigurationError, match="Unknown LLM_PROVIDER"):
        create_provider(settings)
