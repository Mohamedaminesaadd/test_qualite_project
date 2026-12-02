"""Live agent tests: each agent runs once against the configured local Ollama model."""

from __future__ import annotations

from collections.abc import Iterator

import pytest

from aisec_worker.agents.base import AgentRunner
from aisec_worker.catalogue import SafeTestingCatalogue, load_catalogue
from aisec_worker.config import Settings


@pytest.fixture
def live_runner(live_settings: Settings) -> Iterator[AgentRunner]:
    runner = AgentRunner(live_settings)
    try:
        yield runner
    finally:
        runner.close()


@pytest.fixture(scope="session")
def live_catalogue() -> SafeTestingCatalogue:
    return load_catalogue()
