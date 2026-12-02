"""Process-level defaults that must be applied before CrewAI is imported.

CrewAI ships anonymous telemetry (OpenTelemetry) and an optional cloud trace
uploader. This platform processes data from security tests and must stay fully
local (see docs/ARCHITECTURE.md, §5.5), so both are switched off here.

``setdefault`` is used so an operator can still override a value explicitly in
the environment, but the safe value is the default. The variable names were
verified against the pinned CrewAI source (crewai_core/telemetry.py and
crewai/events/listeners/tracing/utils.py).
"""

from __future__ import annotations

import os

PRIVACY_ENV_DEFAULTS: dict[str, str] = {
    "OTEL_SDK_DISABLED": "true",
    "CREWAI_DISABLE_TELEMETRY": "true",
    "CREWAI_DISABLE_TRACKING": "true",
    # Also suppresses the interactive "view your execution traces?" prompt.
    "CREWAI_TRACING_ENABLED": "false",
}


def apply_privacy_defaults() -> None:
    for key, value in PRIVACY_ENV_DEFAULTS.items():
        os.environ.setdefault(key, value)
