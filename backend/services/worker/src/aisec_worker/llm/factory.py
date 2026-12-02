"""Provider registry and per-agent LLM resolution.

Agent definitions refer to *agent keys* (``"api_analyst"``), never to model
names. The model for a key is ``OLLAMA_AGENT_MODELS[key]`` if set, otherwise
``OLLAMA_MODEL``.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import TYPE_CHECKING

from aisec_worker.config import Settings
from aisec_worker.errors import ConfigurationError
from aisec_worker.llm.base import HealthReport, LLMProvider
from aisec_worker.llm.ollama import OllamaProvider

if TYPE_CHECKING:
    from crewai.llms.base_llm import BaseLLM

ProviderBuilder = Callable[[Settings], LLMProvider]

_REGISTRY: dict[str, ProviderBuilder] = {
    "ollama": lambda settings: OllamaProvider(settings.ollama),
}


def register_provider(name: str, builder: ProviderBuilder) -> None:
    """Register an additional (local) provider implementation."""
    _REGISTRY[name] = builder


def create_provider(settings: Settings) -> LLMProvider:
    try:
        builder = _REGISTRY[settings.llm_provider]
    except KeyError as exc:
        raise ConfigurationError(
            f"Unknown LLM_PROVIDER {settings.llm_provider!r}; available: {sorted(_REGISTRY)}"
        ) from exc
    return builder(settings)


class LLMFactory:
    """Hands each agent its LLM. One LLM instance is shared per distinct model."""

    def __init__(
        self,
        provider: LLMProvider,
        *,
        default_model: str,
        agent_models: Mapping[str, str] | None = None,
    ) -> None:
        self.provider = provider
        self.default_model = default_model
        self.agent_models = dict(agent_models or {})
        self._cache: dict[tuple[str, float | None], BaseLLM] = {}

    @classmethod
    def from_settings(cls, settings: Settings, provider: LLMProvider | None = None) -> LLMFactory:
        return cls(
            provider or create_provider(settings),
            default_model=settings.ollama.model,
            agent_models=settings.ollama.agent_models,
        )

    def model_for(self, agent_key: str) -> str:
        return self.agent_models.get(agent_key, self.default_model)

    def for_agent(self, agent_key: str, *, temperature: float | None = None) -> BaseLLM:
        """LLM for ``agent_key``; ``temperature`` overrides OLLAMA_TEMPERATURE for this agent."""
        model = self.model_for(agent_key)
        key = (model, temperature)
        if key not in self._cache:
            self._cache[key] = self.provider.create_llm(model, temperature=temperature)
        return self._cache[key]

    def models_in_use(self, agent_keys: list[str]) -> list[str]:
        return sorted({self.model_for(k) for k in agent_keys})

    def health_check(self, agent_keys: list[str], *, deep: bool = False) -> list[HealthReport]:
        return [self.provider.health_check(m, deep=deep) for m in self.models_in_use(agent_keys)]
