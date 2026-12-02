"""Base class for every tool an agent may hold.

Only subclasses of ``ScanBoundTool`` pass the permission check
(``agents/permissions.py``). A ScanBoundTool:

* is bound at construction to one agent profile (``owner_key``) and one run
  context. The LLM cannot choose the scan, target or service it acts on,
  because no such parameter exists.
* never caches results. CrewAI caches tool results by default, which would
  turn a second ``execute_next_batch("P1")`` into a stale replay.
* exposes only enum or bounded arguments through a strict ``args_schema``.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from crewai.tools import BaseTool
from pydantic import Field


def _never_cache(_args: Any, _result: Any) -> bool:
    return False


class ScanBoundTool(BaseTool):
    owner_key: str = Field(description="Agent profile key this tool is issued to.")
    cache_function: Callable[..., bool] = Field(default=_never_cache)
