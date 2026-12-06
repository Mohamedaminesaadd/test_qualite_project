"""Assembles the laboratory runtime for one campaign, by code, from reviewed configuration.

Every input is configuration a human reviewed, never agent output:

* the lab execution gate (``LAB_EXECUTION_ENABLED`` and a current self-test attestation);
* the registered lab targets (``policies/lab-targets.yaml``), with pinned addresses;
* the operations of the imported specification (deterministic parser, untrusted input
  that can only narrow what the registry already allows);
* the safe testing catalogue, the audit log and the encrypted synthetic accounts;
* the last hop: the lab's OWASP ZAP proxy (``ZAP_PROXY_URL``), itself attached only to
  the internal lab networks. The platform never opens a socket to a target directly.

The runtime is built when execution starts (after the human approval), so planning works
for every target while the gate is closed.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime

import httpx

from aisec_worker.catalogue import SafeTestingCatalogue
from aisec_worker.config import Settings
from aisec_worker.enforcement import (
    ApiSurface,
    AuditLogger,
    ControlledHttpExecutor,
    CredentialVault,
    LabExecutionDisabled,
    LabExecutionGate,
    PayloadPolicy,
    RateLimiter,
    RegistryResolver,
    RequestPolicy,
    ScopeValidator,
    load_targets,
)
from aisec_worker.execution.lab import LabRuntime
from aisec_worker.openapi import parse_openapi
from aisec_worker.policy_files import find_policy_file
from aisec_worker.workflow.store import CampaignStore


def lab_gate(settings: Settings, catalogue: SafeTestingCatalogue) -> LabExecutionGate:
    return LabExecutionGate(
        enabled=settings.lab_execution_enabled,
        attestation_path=settings.security_attestation_path,
        catalogue_sha256=catalogue.sha256,
    )


def load_vault(settings: Settings) -> CredentialVault:
    """The encrypted synthetic accounts; without any, an empty vault (anonymous only)."""
    key, path = settings.vault_key(), settings.credential_vault_path
    if path.is_file():
        return CredentialVault.load(path, key)
    return CredentialVault(key or CredentialVault.generate_key())


def build_lab_runtime(
    settings: Settings,
    *,
    target_id: str,
    spec: bytes,
    store: CampaignStore,
    catalogue: SafeTestingCatalogue,
    clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    transport: httpx.BaseTransport | None = None,
) -> LabRuntime:
    gate = lab_gate(settings, catalogue)
    gate.check()  # LAB-DISABLED / LAB-NO-ATTESTATION / LAB-ATTESTATION-STALE / ...
    proxy = settings.zap_proxy_url
    if not proxy and transport is None:
        raise LabExecutionDisabled(
            "LAB-NO-GATEWAY",
            "ZAP_PROXY_URL is not set: lab requests must leave through the lab's ZAP proxy "
            "(infra/compose.lab-execution.yml)",
        )
    path = find_policy_file("lab-targets.yaml", settings.lab_targets_path)
    if path is None:
        raise LabExecutionDisabled("LAB-NO-REGISTRY", "policies/lab-targets.yaml not found")
    registry = load_targets(path)
    registry.get(target_id)  # SCOPE-TARGET-NOT-REGISTERED
    audit = AuditLogger(settings.audit_log_path, clock=clock, fsync=True)
    executor = ControlledHttpExecutor(
        registry=registry,
        scope=ScopeValidator(registry, RegistryResolver(registry)),
        request_policy=RequestPolicy(ApiSurface.from_digest(target_id, parse_openapi(spec))),
        payload_policy=PayloadPolicy(catalogue, audit=audit),
        rate_limiter=RateLimiter(registry),
        audit=audit,
        vault=load_vault(settings),
        gate=gate,
        transport=transport,
        upstream_proxy=proxy or None,
        now=clock,
    )
    return LabRuntime(executor, store, clock=clock)
