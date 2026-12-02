"""Persistence of campaign state and approvals between flows (and processes).

The planning flow ends at ``AWAITING_APPROVAL``; the execution flow starts only
after a human decision, possibly in another process. PostgreSQL replaces these
stores in a later phase; the interface stays the same.
"""

from __future__ import annotations

import threading
from abc import ABC, abstractmethod
from pathlib import Path

from aisec_worker.errors import ConfigurationError
from aisec_worker.workflow.contracts import (
    SCAN_ID_PATTERN,
    ApprovalDecision,
    ApprovalRequest,
    ScanState,
)


class CampaignStore(ABC):
    @abstractmethod
    def save_state(self, state: ScanState) -> None: ...

    @abstractmethod
    def load_state(self, scan_id: str) -> ScanState | None: ...

    @abstractmethod
    def save_request(self, request: ApprovalRequest) -> None: ...

    @abstractmethod
    def load_request(self, scan_id: str) -> ApprovalRequest | None: ...

    @abstractmethod
    def save_decision(self, decision: ApprovalDecision) -> None: ...

    @abstractmethod
    def load_decision(self, scan_id: str) -> ApprovalDecision | None: ...


class InMemoryCampaignStore(CampaignStore):
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._states: dict[str, str] = {}
        self._requests: dict[str, str] = {}
        self._decisions: dict[str, str] = {}

    def save_state(self, state: ScanState) -> None:
        with self._lock:
            self._states[state.scan_id] = state.model_dump_json()

    def load_state(self, scan_id: str) -> ScanState | None:
        with self._lock:
            raw = self._states.get(scan_id)
        return ScanState.model_validate_json(raw) if raw else None

    def save_request(self, request: ApprovalRequest) -> None:
        with self._lock:
            self._requests[request.scan_id] = request.model_dump_json()
            self._decisions.pop(request.scan_id, None)  # a new request invalidates old decisions

    def load_request(self, scan_id: str) -> ApprovalRequest | None:
        with self._lock:
            raw = self._requests.get(scan_id)
        return ApprovalRequest.model_validate_json(raw) if raw else None

    def save_decision(self, decision: ApprovalDecision) -> None:
        with self._lock:
            self._decisions[decision.scan_id] = decision.model_dump_json()

    def load_decision(self, scan_id: str) -> ApprovalDecision | None:
        with self._lock:
            raw = self._decisions.get(scan_id)
        return ApprovalDecision.model_validate_json(raw) if raw else None


class FileCampaignStore(CampaignStore):
    """``<root>/<scan_id>/{state,approval_request,approval_decision}.json``."""

    def __init__(self, root: Path) -> None:
        self.root = root

    def _dir(self, scan_id: str) -> Path:
        import re

        if not re.fullmatch(SCAN_ID_PATTERN, scan_id):
            raise ConfigurationError(f"invalid scan id {scan_id!r}")
        path = self.root / scan_id
        path.mkdir(parents=True, exist_ok=True)
        return path

    def _write(self, scan_id: str, name: str, text: str) -> None:
        target = self._dir(scan_id) / name
        tmp = target.with_suffix(".tmp")
        tmp.write_text(text, encoding="utf-8")
        tmp.replace(target)  # atomic on POSIX

    def _read(self, scan_id: str, name: str) -> str | None:
        path = self._dir(scan_id) / name
        return path.read_text(encoding="utf-8") if path.exists() else None

    def save_state(self, state: ScanState) -> None:
        self._write(state.scan_id, "state.json", state.model_dump_json(indent=2))

    def load_state(self, scan_id: str) -> ScanState | None:
        raw = self._read(scan_id, "state.json")
        return ScanState.model_validate_json(raw) if raw else None

    def save_request(self, request: ApprovalRequest) -> None:
        self._write(request.scan_id, "approval_request.json", request.model_dump_json(indent=2))
        decision = self._dir(request.scan_id) / "approval_decision.json"
        decision.unlink(missing_ok=True)

    def load_request(self, scan_id: str) -> ApprovalRequest | None:
        raw = self._read(scan_id, "approval_request.json")
        return ApprovalRequest.model_validate_json(raw) if raw else None

    def save_decision(self, decision: ApprovalDecision) -> None:
        self._write(decision.scan_id, "approval_decision.json", decision.model_dump_json(indent=2))

    def load_decision(self, scan_id: str) -> ApprovalDecision | None:
        raw = self._read(scan_id, "approval_decision.json")
        return ApprovalDecision.model_validate_json(raw) if raw else None
