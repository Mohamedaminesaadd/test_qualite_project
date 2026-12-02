"""Provider-agnostic LLM abstraction.

Agents never construct LLM clients or name models. They ask an ``LLMFactory``
(see ``factory.py``) for "the LLM for agent X"; the factory asks the configured
``LLMProvider`` to build it. Swapping or adding a local backend (e.g. vLLM)
therefore touches one class, not every agent.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from datetime import UTC, datetime
from enum import StrEnum
from typing import TYPE_CHECKING, Any, ClassVar

from pydantic import BaseModel, Field

if TYPE_CHECKING:
    from crewai.llms.base_llm import BaseLLM


class HealthStatus(StrEnum):
    HEALTHY = "healthy"  # everything needed works
    DEGRADED = "degraded"  # usable, but with a configuration problem worth fixing
    UNHEALTHY = "unhealthy"  # cannot serve requests


class HealthCheck(BaseModel):
    name: str
    ok: bool
    severity: HealthStatus = Field(
        description="Status this check imposes on the report when it fails.",
    )
    detail: str
    latency_ms: float | None = None
    data: dict[str, Any] = Field(default_factory=dict)


class HealthReport(BaseModel):
    provider: str
    base_url: str
    model: str
    status: HealthStatus
    checks: list[HealthCheck]
    checked_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @property
    def usable(self) -> bool:
        return self.status is not HealthStatus.UNHEALTHY

    def failed(self) -> list[HealthCheck]:
        return [c for c in self.checks if not c.ok]

    @classmethod
    def from_checks(
        cls, *, provider: str, base_url: str, model: str, checks: list[HealthCheck]
    ) -> HealthReport:
        status = HealthStatus.HEALTHY
        for check in checks:
            if check.ok:
                continue
            if check.severity is HealthStatus.UNHEALTHY:
                status = HealthStatus.UNHEALTHY
                break
            status = HealthStatus.DEGRADED
        return cls(provider=provider, base_url=base_url, model=model, status=status, checks=checks)


class LLMProvider(ABC):
    """A local LLM backend that can build CrewAI LLMs and report its own health."""

    name: ClassVar[str]

    @abstractmethod
    def create_llm(self, model: str, *, temperature: float | None = None) -> BaseLLM:
        """Return a CrewAI LLM bound to ``model`` (``temperature`` overrides the default)."""

    @abstractmethod
    def health_check(self, model: str, *, deep: bool = False) -> HealthReport:
        """Check connectivity and model readiness. ``deep`` also runs a tiny inference."""

    @abstractmethod
    def list_models(self) -> list[str]:
        """Names of models installed on the backend."""

    def close(self) -> None:  # noqa: B027 - optional hook, intentionally empty
        """Release network resources."""
