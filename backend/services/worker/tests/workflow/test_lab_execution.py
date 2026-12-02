"""The complete workflow executing through the enforcement layer (LabRuntime + controlled executor).

The lab target is an ``httpx.MockTransport`` (no sockets), but every request takes the real
path: approval re-derived from the store, PayloadPolicy, RequestPolicy, ScopeValidator,
RateLimiter, credentials from the vault, sanitised evidence, audit.
"""

from __future__ import annotations

import dataclasses
import json
from collections.abc import Callable
from datetime import datetime

import httpx
import pytest

from aisec_worker.demo.mock_lab import MOCK_TARGET_ID, mock_spec
from aisec_worker.enforcement import (
    ApiSurface,
    AuditLogger,
    ControlledHttpExecutor,
    CredentialVault,
    PayloadPolicy,
    RateLimiter,
    RegisteredTarget,
    RequestPolicy,
    ScopeValidator,
    StaticResolver,
    SyntheticAccount,
    TargetRegistry,
)
from aisec_worker.errors import ExecutionNotAuthorizedError
from aisec_worker.execution.lab import LabRuntime
from aisec_worker.openapi import parse_openapi
from aisec_worker.workflow.campaign import SecurityTestingCampaign
from aisec_worker.workflow.contracts import ScanPhase

LAB_IP = "10.77.0.10"
SECRET = "aisec-lab-secret-9x8y7z"


def _library(request: httpx.Request) -> httpx.Response:
    path, method = request.url.path, request.method
    if path.startswith("/api/members/") and method == "GET":
        return httpx.Response(200, json={"id": int(path.rsplit("/", 1)[1]), "name": "Bob",
                                         "passwordHash": "$2b$10$" + "a" * 53})  # fmt: skip
    if path.startswith("/api/members/") and method == "PATCH":
        return httpx.Response(
            200, json={"id": 1, "role": json.loads(request.read() or b"{}").get("role", "member")}
        )
    if path == "/api/books" and "'" in request.url.params.get("q", ""):
        return httpx.Response(500, text='SQLITE_ERROR: near "\'": syntax error at Database.all')
    if path == "/api/admin/reports":
        return httpx.Response(403, json={"error": "forbidden"})
    if path == "/api/auth/login":
        return httpx.Response(401, json={"error": "invalid credentials"})
    return httpx.Response(200, json=[{"id": 1, "title": "Dune"}])


def _runtime(harness, seen: list[httpx.Request]) -> tuple[LabRuntime, AuditLogger]:  # type: ignore[no-untyped-def]
    clock: Callable[[], datetime] = lambda: harness.now[0]  # noqa: E731
    registry = TargetRegistry(
        RegisteredTarget(
            target_id=MOCK_TARGET_ID,
            name="Mock Library (lab)",
            base_url="http://mock-library.lab:8080/",
            allowed_hosts=("mock-library.lab",),
            allowed_ports=(8080,),
            lab_networks=("10.77.0.0/24",),
            path_prefixes=("/api",),
            canary_url="http://canary.lab:8080/aisec-canary",
            requests_per_second=50,
            burst=50,
        )
    )
    surface = ApiSurface.from_digest(MOCK_TARGET_ID, parse_openapi(mock_spec()))
    vault = CredentialVault(CredentialVault.generate_key())
    vault.add(
        SyntheticAccount(profile="user_a", username="aisec-member-1", secret=SECRET, object_id="1")
    )
    vault.add(SyntheticAccount(profile="user_b", username="aisec-member-2", secret=SECRET + "b",
                               object_id="2"))  # fmt: skip
    audit = AuditLogger(clock=clock)

    def lab(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return _library(request)

    executor = ControlledHttpExecutor(
        registry=registry,
        scope=ScopeValidator(registry, StaticResolver({"mock-library.lab": [LAB_IP]})),
        request_policy=RequestPolicy(surface),
        payload_policy=PayloadPolicy(harness.deps.catalogue, audit=audit),
        rate_limiter=RateLimiter(registry, sleep=lambda _s: None),
        audit=audit,
        vault=vault,
        gate=None,
        transport=httpx.MockTransport(lab),
        now=clock,
    )
    return LabRuntime(executor, harness.deps.store, clock=clock), audit


def test_complete_workflow_executes_only_through_the_enforcement_layer(make_harness) -> None:  # type: ignore[no-untyped-def]
    harness = make_harness("scan-lab-001")
    seen: list[httpx.Request] = []
    runtime, audit = _runtime(harness, seen)
    planned = harness.plan()
    assert planned.phase is ScanPhase.AWAITING_APPROVAL

    with pytest.raises(ExecutionNotAuthorizedError):  # no human decision yet
        runtime.factory("scan-lab-001", planned.approval_request.counts_by_priority, 10)
    assert seen == []

    harness.approve()
    deps = dataclasses.replace(
        harness.deps,
        execution_service_factory=runtime.factory,
        evidence_provider=runtime,
        simulated=False,
    )
    done = SecurityTestingCampaign(deps).execute()

    assert done.phase is ScanPhase.COMPLETED, [(s.stage, s.status, s.error) for s in done.stages]
    assert done.execution is not None and done.execution.simulated is False
    assert done.execution.executed_refs and done.execution.evidence
    assert seen, "requests reached the lab"
    for request in seen:  # every request went to the pinned lab address as the registered host
        assert request.url.host == LAB_IP and request.headers["host"] == "mock-library.lab:8080"
    sent = audit.events("request.sent", "allowed")
    assert len(sent) == len(seen)
    evidence = json.dumps([e.model_dump(mode="json") for e in done.execution.evidence])
    assert SECRET not in evidence and "$2b$10$" not in evidence  # scrubbed and redacted
    assert all("x-aisec-simulated" not in e.response_headers for e in done.execution.evidence)
    assert done.report is not None and done.report.scan_id == "scan-lab-001"


def test_lab_runtime_refuses_counts_that_differ_from_the_approved_plan(make_harness) -> None:  # type: ignore[no-untyped-def]
    harness = make_harness("scan-lab-002")
    runtime, _ = _runtime(harness, [])
    planned = harness.plan()
    harness.approve()
    counts = dict(planned.approval_request.counts_by_priority)
    first = next(iter(counts))
    counts[first] += 1
    with pytest.raises(ExecutionNotAuthorizedError, match="differ"):
        runtime.factory("scan-lab-002", counts, 10)


def test_lab_runtime_refuses_a_rejected_or_expired_campaign(make_harness) -> None:  # type: ignore[no-untyped-def]
    harness = make_harness("scan-lab-003")
    runtime, _ = _runtime(harness, [])
    planned = harness.plan()
    counts = planned.approval_request.counts_by_priority
    harness.approve(approve=False)
    with pytest.raises(ExecutionNotAuthorizedError, match="rejected"):
        runtime.factory("scan-lab-003", counts, 10)

    other = make_harness("scan-lab-004")
    runtime, _ = _runtime(other, [])
    planned = other.plan()
    other.approve()
    other.advance(hours=48)
    with pytest.raises(ExecutionNotAuthorizedError, match="expired"):
        runtime.factory("scan-lab-004", planned.approval_request.counts_by_priority, 10)


def test_unhealthy_target_defers_remaining_tests_in_order(make_harness) -> None:  # type: ignore[no-untyped-def]
    harness = make_harness("scan-lab-005")
    runtime, _ = _runtime(harness, [])
    planned = harness.plan()
    harness.approve()
    service = runtime.factory("scan-lab-005", planned.approval_request.counts_by_priority, 50)
    service._transport_failures = 3
    priority = next(p for p, q in service._queues.items() if len(q) >= 2)
    before = [t.ref for t in service._queues[priority]]
    result = service.execute_next_batch("scan-lab-005", priority, 10)
    assert (result.executed, result.target_health) == (0, "unhealthy")
    assert [t.ref for t in service._queues[priority]] == before
