"""Live tests: use the real .env of the worker and a running Ollama server.

Run with:  pytest -m integration   (from backend/services/worker, or `make test-integration`)
"""

from __future__ import annotations

from pathlib import Path

import pytest

from aisec_worker.config import Settings, load_settings
from aisec_worker.logging_setup import configure_logging

WORKER_ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(scope="session")
def live_settings() -> Settings:
    mp = pytest.MonkeyPatch()
    mp.chdir(WORKER_ROOT)  # read backend/services/worker/.env
    try:
        settings = load_settings()
    finally:
        mp.undo()
    configure_logging(settings.log_level, settings.log_format)
    return settings
