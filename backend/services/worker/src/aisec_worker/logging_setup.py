"""Structured logging (structlog) for the worker.

* ``LOG_FORMAT=json``  -> one JSON object per line (production, log shipping).
* ``LOG_FORMAT=console`` -> coloured key=value lines (development).

Records from the standard ``logging`` module (CrewAI, httpx, openai, ...) are
routed through the same processor chain, so every line has the same shape.
Logs go to **stderr**; stdout is reserved for command results (e.g. demo JSON).
"""

from __future__ import annotations

import logging
import sys
from typing import Any, Literal

import structlog

_NOISY_LOGGERS = (
    "httpx",
    "httpcore",
    "openai",
    "urllib3",
    "opentelemetry",
    "crewai_core.settings",  # "Using config path: ..." on every start
)

_configured = False


def configure_logging(
    level: str = "INFO",
    fmt: Literal["console", "json"] = "console",
    *,
    force: bool = False,
) -> None:
    """Configure structlog + stdlib logging once per process (idempotent unless ``force``)."""
    global _configured
    if _configured and not force:
        return

    shared: list[Any] = [
        structlog.contextvars.merge_contextvars,
        structlog.stdlib.add_log_level,
        structlog.stdlib.add_logger_name,
        structlog.processors.TimeStamper(fmt="iso", utc=True),
        structlog.processors.StackInfoRenderer(),
    ]

    renderer: Any
    if fmt == "json":
        renderer = structlog.processors.JSONRenderer()
        exc_processors: list[Any] = [structlog.processors.dict_tracebacks]
    else:
        renderer = structlog.dev.ConsoleRenderer(colors=sys.stderr.isatty())
        exc_processors = []

    structlog.configure(
        processors=[
            *shared,
            structlog.stdlib.PositionalArgumentsFormatter(),
            structlog.stdlib.ProcessorFormatter.wrap_for_formatter,
        ],
        logger_factory=structlog.stdlib.LoggerFactory(),
        wrapper_class=structlog.stdlib.BoundLogger,
        cache_logger_on_first_use=True,
    )

    formatter = structlog.stdlib.ProcessorFormatter(
        foreign_pre_chain=shared,
        processors=[
            structlog.stdlib.ProcessorFormatter.remove_processors_meta,
            *exc_processors,
            renderer,
        ],
    )

    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(formatter)

    root = logging.getLogger()
    root.handlers = [handler]
    root.setLevel(level.upper())

    noisy_level = logging.DEBUG if level.upper() == "DEBUG" else logging.WARNING
    for name in _NOISY_LOGGERS:
        logging.getLogger(name).setLevel(noisy_level)

    _configured = True


def get_logger(name: str | None = None, **initial: Any) -> structlog.stdlib.BoundLogger:
    return structlog.get_logger(name, **initial)  # type: ignore[no-any-return]
