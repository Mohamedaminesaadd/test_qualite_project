"""HTTP client for the internal execution gateway (the gateway itself is a later phase).

Contract (docs/ARCHITECTURE.md §7.3), on the internal network only:

    POST /internal/v1/executions/batch          {"scan_id", "priority", "max"}
    POST /internal/v1/executions/retry          {"scan_id", "error_class"}
    GET  /internal/v1/scans/{scan_id}/execution-status
    POST /internal/v1/scans/{scan_id}/pause     {"reason"}

Every request is HMAC-SHA256 signed over method, path, timestamp, nonce and the
body hash, so the gateway can authenticate the worker and reject replays.
Bodies carry a scan id and enums only; the gateway builds every target request
itself from DB-approved test cases.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import time
from typing import Any, TypeVar

import httpx
from pydantic import BaseModel, Field, SecretStr, ValidationError

from aisec_worker.config import Settings
from aisec_worker.contracts.common import Priority
from aisec_worker.contracts.execution import (
    BatchResult,
    ExecutionStatus,
    PauseReason,
    RetryableErrorClass,
)
from aisec_worker.errors import (
    ConfigurationError,
    ExecutionNotAuthorizedError,
    ExecutionServiceError,
    ExecutionServiceUnavailableError,
)
from aisec_worker.execution.service import ExecutionService

_SCAN_ID = re.compile(r"^[A-Za-z0-9_\-]{1,64}$")
M = TypeVar("M", bound=BaseModel)


def signature(key: bytes, method: str, path: str, timestamp: str, nonce: str, body: bytes) -> str:
    canonical = "\n".join(
        [method.upper(), path, timestamp, nonce, hashlib.sha256(body).hexdigest()]
    )
    return hmac.new(key, canonical.encode("utf-8"), hashlib.sha256).hexdigest()


class GatewayExecutionClient(ExecutionService):
    def __init__(
        self,
        base_url: str,
        *,
        key: SecretStr,
        key_id: str = "worker",
        timeout_s: float = 30.0,
        http_client: httpx.Client | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self._key = key
        self._key_id = key_id
        self._owns = http_client is None
        self._http = http_client or httpx.Client(timeout=timeout_s, follow_redirects=False)

    @classmethod
    def from_settings(cls, settings: Settings) -> GatewayExecutionClient:
        if not settings.execution_service_url or settings.execution_service_key is None:
            raise ConfigurationError(
                "EXECUTION_SERVICE_URL and EXECUTION_SERVICE_KEY are required to execute tests"
            )
        return cls(
            settings.execution_service_url,
            key=settings.execution_service_key,
            key_id=settings.execution_service_key_id,
        )

    def close(self) -> None:
        if self._owns:
            self._http.close()

    # -- transport ---------------------------------------------------------------------------

    @staticmethod
    def _scan_path(scan_id: str) -> str:
        if not _SCAN_ID.fullmatch(scan_id):
            raise ExecutionServiceError("invalid scan id")
        return scan_id

    def _request(self, method: str, path: str, body: dict[str, Any] | None, model: type[M]) -> M:
        payload = (
            b""
            if body is None
            else json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
        )
        timestamp, nonce = str(int(time.time())), secrets.token_hex(16)
        headers = {
            "Content-Type": "application/json",
            "X-AISec-Key-Id": self._key_id,
            "X-AISec-Timestamp": timestamp,
            "X-AISec-Nonce": nonce,
            "X-AISec-Signature": signature(
                self._key.get_secret_value().encode(), method, path, timestamp, nonce, payload
            ),
        }
        try:
            response = self._http.request(
                method, f"{self.base_url}{path}", content=payload or None, headers=headers
            )
        except httpx.TransportError as exc:
            raise ExecutionServiceUnavailableError(f"execution gateway unreachable: {exc}") from exc
        if response.status_code in (401, 403):
            raise ExecutionNotAuthorizedError(
                f"gateway refused the request ({response.status_code})"
            )
        if response.status_code in (409, 423):
            raise ExecutionNotAuthorizedError(
                "scan is not executable (not approved, paused or revoked)"
            )
        if response.status_code >= 400:
            raise ExecutionServiceError(f"gateway returned HTTP {response.status_code}")
        try:
            return model.model_validate_json(response.content)
        except ValidationError as exc:
            raise ExecutionServiceError("gateway returned an unexpected response shape") from exc

    # -- ExecutionService --------------------------------------------------------------------

    def execute_next_batch(self, scan_id: str, priority: Priority, max_tests: int) -> BatchResult:
        body = {"scan_id": self._scan_path(scan_id), "priority": priority, "max": int(max_tests)}
        return self._request("POST", "/internal/v1/executions/batch", body, BatchResult)

    def status(self, scan_id: str) -> ExecutionStatus:
        path = f"/internal/v1/scans/{self._scan_path(scan_id)}/execution-status"
        return self._request("GET", path, None, ExecutionStatus)

    def retry_failed(self, scan_id: str, error_class: RetryableErrorClass) -> BatchResult:
        body = {"scan_id": self._scan_path(scan_id), "error_class": error_class}
        return self._request("POST", "/internal/v1/executions/retry", body, BatchResult)

    def pause(self, scan_id: str, reason: PauseReason) -> ExecutionStatus:
        path = f"/internal/v1/scans/{self._scan_path(scan_id)}/pause"
        return self._request("POST", path, {"reason": reason}, ExecutionStatus)

    # -- read-only results ---------------------------------------------------------------------

    def zap_alerts(self, scan_id: str) -> list[dict[str, Any]]:
        """ZAP alerts the gateway recorded for this scan (GET only; never starts a scan)."""
        path = f"/internal/v1/scans/{self._scan_path(scan_id)}/zap-alerts"
        return self._request("GET", path, None, ZapAlertsEnvelope).alerts


class ZapAlertsEnvelope(BaseModel):
    alerts: list[dict[str, Any]] = Field(default_factory=list, max_length=5000)
