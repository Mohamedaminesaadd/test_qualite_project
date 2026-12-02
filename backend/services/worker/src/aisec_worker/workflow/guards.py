"""Workflow error types and invariant checks (no imports from other workflow modules)."""

from __future__ import annotations

from typing import TypeVar

from aisec_worker.errors import CrewExecutionError

T = TypeVar("T")


class WorkflowError(CrewExecutionError):
    code = "workflow_error"


def require(value: T | None, name: str) -> T:
    """Stage prerequisites; unlike ``assert`` this survives ``python -O``."""
    if value is None:
        raise WorkflowError(f"workflow invariant violated: {name} is missing (stage order)")
    return value
