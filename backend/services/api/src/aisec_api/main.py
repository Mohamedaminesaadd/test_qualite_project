"""ASGI entry point: ``uvicorn aisec_api.main:app`` (run ``alembic upgrade head`` first)."""

from __future__ import annotations

from aisec_api.app import create_app
from aisec_api.settings import ApiSettings
from aisec_worker.config import load_settings
from aisec_worker.logging_setup import configure_logging

_settings = load_settings()
configure_logging(_settings.log_level, _settings.log_format)
app = create_app(api_settings=ApiSettings(), settings=_settings)
