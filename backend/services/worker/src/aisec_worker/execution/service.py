"""The deterministic execution service interface.

The Executor agent never touches the network. Its tools call an
``ExecutionService``, which in production is the separate execution gateway
(docs/ARCHITECTURE.md §8.4). The gateway re-verifies authorization, approvals
and content hashes, builds requests from the target registry, and enforces
scope, rate limits and the kill switch. Every method takes a scan id plus
enums; none accepts a URL, host, payload or test definition.
"""

from __future__ import annotations

from abc import ABC, abstractmethod

from aisec_worker.contracts.common import Priority
from aisec_worker.contracts.execution import (
    BatchResult,
    ExecutionStatus,
    PauseReason,
    RetryableErrorClass,
)


class ExecutionService(ABC):
    @abstractmethod
    def execute_next_batch(self, scan_id: str, priority: Priority, max_tests: int) -> BatchResult:
        """Run up to ``max_tests`` approved, not-yet-executed tests of ``priority``."""

    @abstractmethod
    def status(self, scan_id: str) -> ExecutionStatus:
        """Authoritative execution status (counts, budget, health, authorization)."""

    @abstractmethod
    def retry_failed(self, scan_id: str, error_class: RetryableErrorClass) -> BatchResult:
        """Retry transient failures of one class once."""

    @abstractmethod
    def pause(self, scan_id: str, reason: PauseReason) -> ExecutionStatus:
        """Stop sending requests for this scan."""

    def close(self) -> None:  # noqa: B027 - optional hook
        """Release resources."""
