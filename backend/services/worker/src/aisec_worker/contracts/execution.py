"""Execution contracts.

``BatchResult`` and ``ExecutionStatus`` come from the deterministic execution
service (never from an LLM) and carry counts only. Response bodies stay out of
the Executor agent's context. ``ExecutionSummary`` is the Executor agent's
output; its counts are checked against the service's authoritative status.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from aisec_worker.contracts.common import Priority, StrictModel, Text

ErrorClass = Literal["timeout", "rate_limited", "connection", "server_error", "blocked_by_policy"]
RetryableErrorClass = Literal["timeout", "rate_limited", "connection"]
TargetHealth = Literal["healthy", "degraded", "unhealthy"]
PauseReason = Literal["target_unhealthy", "budget_exhausted", "error_rate_high", "operator_policy"]
StopReason = Literal[
    "completed",
    "budget_exhausted",
    "target_unhealthy",
    "error_rate_high",
    "operator_policy",
    "nothing_to_execute",
    "tool_call_limit",
]


class _ServiceModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class BatchResult(_ServiceModel):
    scan_id: str
    priority: Priority | None
    requested: int = Field(ge=0)
    executed: int = Field(ge=0)
    failed: int = Field(ge=0)
    error_classes: dict[ErrorClass, int] = Field(default_factory=dict)
    remaining_in_priority: int = Field(ge=0)
    target_health: TargetHealth
    budget_remaining: int = Field(ge=0)


class ExecutionStatus(_ServiceModel):
    scan_id: str
    state: Literal["ready", "executing", "paused", "completed", "cancelled"]
    executed: int = Field(ge=0)
    failed: int = Field(ge=0)
    remaining: dict[Priority, int]
    budget_remaining: int = Field(ge=0)
    target_health: TargetHealth
    authorized: bool

    @property
    def total_remaining(self) -> int:
        return sum(self.remaining.values())


class ExecutionRequest(BaseModel):
    """Executor agent input: an approved plan reduced to counts."""

    model_config = ConfigDict(extra="forbid")

    scan_id: str = Field(pattern=r"^[A-Za-z0-9_\-]{1,64}$")
    approved_tests: dict[Priority, int]
    budget: int = Field(ge=0, description="Maximum requests the gateway will send.")


class ExecutionSummary(StrictModel):
    batches_requested: int = Field(ge=0, le=100)
    tests_executed: int = Field(ge=0)
    tests_failed: int = Field(ge=0)
    priorities_completed: list[Priority] = Field(max_length=3)
    stop_reason: StopReason
    notes: list[Text] = Field(max_length=6)
