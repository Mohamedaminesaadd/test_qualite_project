"""Execution service: simulation, signed gateway client contract, deterministic fallback."""

from __future__ import annotations

import json

import httpx
import pytest
from pydantic import SecretStr

from aisec_worker.config import OllamaSettings, load_settings
from aisec_worker.contracts.execution import ExecutionRequest
from aisec_worker.errors import (
    ConfigurationError,
    ExecutionNotAuthorizedError,
    ExecutionServiceError,
    ExecutionServiceUnavailableError,
)
from aisec_worker.execution import (
    GatewayExecutionClient,
    SimulatedExecutionService,
    run_deterministic_execution,
)
from aisec_worker.execution.gateway_client import signature

KEY = SecretStr("test-hmac-key")
STATUS = {
    "scan_id": "scan-1", "state": "executing", "executed": 3, "failed": 0,
    "remaining": {"P1": 0, "P2": 2, "P3": 0}, "budget_remaining": 97,
    "target_health": "healthy", "authorized": True,
}  # fmt: skip
BATCH = {
    "scan_id": "scan-1", "priority": "P1", "requested": 3, "executed": 3, "failed": 0,
    "error_classes": {}, "remaining_in_priority": 0, "target_health": "healthy",
    "budget_remaining": 97,
}  # fmt: skip


def _client(handler) -> GatewayExecutionClient:
    return GatewayExecutionClient(
        "http://gateway:8081",
        key=KEY,
        http_client=httpx.Client(transport=httpx.MockTransport(handler)),
    )


def test_requests_are_hmac_signed_and_carry_only_ids_and_enums() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        h = request.headers
        expected = signature(
            KEY.get_secret_value().encode(), request.method, request.url.path,
            h["X-AISec-Timestamp"], h["X-AISec-Nonce"], request.content,
        )  # fmt: skip
        assert h["X-AISec-Signature"] == expected
        return httpx.Response(200, json=BATCH)

    result = _client(handler).execute_next_batch("scan-1", "P1", 10)
    assert result.executed == 3
    body = json.loads(seen[0].content)
    assert body == {"scan_id": "scan-1", "priority": "P1", "max": 10}
    assert seen[0].url.path == "/internal/v1/executions/batch"


@pytest.mark.parametrize(
    ("status", "error"),
    [
        (401, ExecutionNotAuthorizedError),
        (403, ExecutionNotAuthorizedError),
        (409, ExecutionNotAuthorizedError),
        (500, ExecutionServiceError),
    ],
)
def test_gateway_errors_are_typed(status: int, error: type[Exception]) -> None:
    with pytest.raises(error):
        _client(lambda _r: httpx.Response(status)).status("scan-1")


def test_unreachable_gateway_is_typed() -> None:
    def handler(_r: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused")

    with pytest.raises(ExecutionServiceUnavailableError):
        _client(handler).status("scan-1")


def test_scan_id_cannot_inject_paths() -> None:
    with pytest.raises(ExecutionServiceError, match="invalid scan id"):
        _client(lambda _r: httpx.Response(200, json=STATUS)).status("../../admin")


def test_unexpected_response_shape_is_rejected() -> None:
    with pytest.raises(ExecutionServiceError, match="unexpected response"):
        _client(lambda _r: httpx.Response(200, json={"hello": "world"})).status("scan-1")


def test_gateway_url_must_be_internal_and_configured() -> None:
    ollama = OllamaSettings(model="m:1")
    with pytest.raises(ConfigurationError, match="internal address"):
        load_settings(ollama=ollama, execution_service_url="https://gateway.example.com")
    with pytest.raises(ConfigurationError, match="required"):
        GatewayExecutionClient.from_settings(load_settings(ollama=ollama))


def test_simulated_service_enforces_authorization_and_budget() -> None:
    svc = SimulatedExecutionService(scan_id="s", approved={"P1": 5}, budget=3)
    assert svc.execute_next_batch("s", "P1", 10).executed == 3
    assert svc.status("s").budget_remaining == 0
    with pytest.raises(ExecutionNotAuthorizedError):
        svc.execute_next_batch("other-scan", "P1", 1)
    svc.authorized = False
    with pytest.raises(ExecutionNotAuthorizedError):
        svc.execute_next_batch("s", "P1", 1)


def test_deterministic_fallback_completes_in_priority_order() -> None:
    svc = SimulatedExecutionService(scan_id="s", approved={"P1": 3, "P2": 4, "P3": 1})
    summary = run_deterministic_execution(
        svc, ExecutionRequest(scan_id="s", approved_tests=svc.approved, budget=100), batch_size=2
    )
    assert summary.stop_reason == "completed"
    assert summary.tests_executed == 8
    assert summary.priorities_completed == ["P1", "P2", "P3"]
    priorities = [args[0] for name, args in svc.calls if name == "execute_next_batch"]
    assert priorities == sorted(priorities)  # P1s, then P2s, then P3


def test_deterministic_fallback_pauses_on_unhealthy_target() -> None:
    svc = SimulatedExecutionService(scan_id="s", approved={"P1": 10}, health_after={2: "unhealthy"})
    summary = run_deterministic_execution(
        svc, ExecutionRequest(scan_id="s", approved_tests=svc.approved, budget=100), batch_size=5
    )
    assert summary.stop_reason == "target_unhealthy"
    assert svc.status("s").state == "paused"
