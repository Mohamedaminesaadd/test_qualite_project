"""Offline lab for the security suite: static DNS, a MockTransport target, fake clocks."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx

from aisec_worker.catalogue import SafeTestingCatalogue, content_sha256, load_catalogue
from aisec_worker.contracts.test_plan import TestCaseSpec
from aisec_worker.enforcement import (
    ApiSurface,
    AuditLogger,
    CampaignAuthorization,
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
from support.builders import shop_digest

TARGET_ID = "lab-shop"
HOST = "shop.lab"
LAB_IP = "10.20.0.5"
BASE = f"http://{HOST}:8080"
SECRET_A = "aisec-secret-A-7f3k9"
SECRET_B = "aisec-secret-B-2m8q4"
NOW = datetime(2026, 12, 2, 9, 0, tzinfo=UTC)


def make_target(**overrides: Any) -> RegisteredTarget:
    data: dict[str, Any] = {
        "target_id": TARGET_ID,
        "name": "Shop (lab)",
        "base_url": f"{BASE}/",
        "allowed_hosts": [HOST],
        "allowed_ports": [8080],
        "lab_networks": ["10.20.0.0/24"],
        "path_prefixes": ["/api", "/rest"],
        "excluded_paths": ["/api/admin"],
        "requests_per_second": 50,
        "burst": 50,
        "canary_url": "http://canary.lab:8080/aisec-canary",
    }
    data.update(overrides)
    return RegisteredTarget.model_validate(data)


class FakeClock:
    def __init__(self) -> None:
        self.t = 1000.0
        self.sleeps: list[float] = []

    def __call__(self) -> float:
        return self.t

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.t += seconds


@dataclass
class LabServer:
    """A mock lab target. Records every request that actually 'left' the executor."""

    routes: dict[str, Callable[[httpx.Request], httpx.Response]] = field(default_factory=dict)
    requests: list[httpx.Request] = field(default_factory=list)

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        handler = self.routes.get(request.url.path)
        if handler is not None:
            return handler(request)
        return httpx.Response(200, json={"ok": True, "path": request.url.path})


@dataclass
class Lab:
    registry: TargetRegistry
    resolver: StaticResolver
    scope: ScopeValidator
    surface: ApiSurface
    request_policy: RequestPolicy
    catalogue: SafeTestingCatalogue
    audit: AuditLogger
    payload_policy: PayloadPolicy
    vault: CredentialVault
    clock: FakeClock
    limiter: RateLimiter
    server: LabServer

    def executor(self, **overrides: Any) -> ControlledHttpExecutor:
        kwargs: dict[str, Any] = {
            "registry": self.registry,
            "scope": self.scope,
            "request_policy": self.request_policy,
            "payload_policy": self.payload_policy,
            "rate_limiter": self.limiter,
            "audit": self.audit,
            "vault": self.vault,
            "gate": None,
            "transport": httpx.MockTransport(self.server),
            "now": lambda: NOW,
            "monotonic": self.clock,
        }
        kwargs.update(overrides)
        return ControlledHttpExecutor(**kwargs)

    def authorize(self, *tests: TestCaseSpec, **overrides: Any) -> CampaignAuthorization:
        data: dict[str, Any] = {
            "scan_id": "scan-sec-001",
            "target_id": TARGET_ID,
            "authorization_id": "auth-sec-001",
            "plan_sha256": "a" * 64,
            "approver": "alice.secops",
            "approved_at": NOW - timedelta(minutes=5),
            "expires_at": NOW + timedelta(hours=1),
            "test_hashes": frozenset(content_sha256(t) for t in tests) or frozenset({"0" * 64}),
        }
        data.update(overrides)
        return CampaignAuthorization.model_validate(data)


def make_vault() -> CredentialVault:
    vault = CredentialVault(CredentialVault.generate_key())
    vault.add(SyntheticAccount(profile="user_a", username="aisec-user-a", secret=SECRET_A,
                               object_id="1"))  # fmt: skip
    vault.add(SyntheticAccount(profile="user_b", username="user.b@shop.lab", secret=SECRET_B,
                               object_id="2"))  # fmt: skip
    return vault


def make_lab() -> Lab:
    registry = TargetRegistry(make_target())
    resolver = StaticResolver({HOST: [LAB_IP], "canary.lab": ["10.20.0.53"]})
    surface = ApiSurface.from_digest(TARGET_ID, shop_digest())
    catalogue = load_catalogue()
    audit = AuditLogger(clock=lambda: NOW)
    clock = FakeClock()
    return Lab(
        registry=registry,
        resolver=resolver,
        scope=ScopeValidator(registry, resolver),
        surface=surface,
        request_policy=RequestPolicy(surface),
        catalogue=catalogue,
        audit=audit,
        payload_policy=PayloadPolicy(catalogue, audit=audit),
        vault=make_vault(),
        clock=clock,
        limiter=RateLimiter(registry, clock=clock, sleep=clock.sleep),
        server=LabServer(),
    )
