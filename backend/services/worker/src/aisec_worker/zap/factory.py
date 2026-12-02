"""Builds the ZAP controller and the active-scan guard from settings (code, never agents)."""

from __future__ import annotations

from aisec_worker.catalogue import load_catalogue
from aisec_worker.config import Settings
from aisec_worker.enforcement import (
    AuditLogger,
    LabExecutionGate,
    RateLimiter,
    RegistryResolver,
    ScopeValidator,
    TargetRegistry,
    load_targets,
)
from aisec_worker.errors import ConfigurationError
from aisec_worker.policy_files import find_policy_file
from aisec_worker.zap.active import ActiveScanGuard
from aisec_worker.zap.client import ZapClient, ZapProxyChannel
from aisec_worker.zap.lab import ZapLabController


def load_registry(settings: Settings) -> TargetRegistry:
    path = find_policy_file("lab-targets.yaml", settings.lab_targets_path)
    if path is None:
        raise ConfigurationError("no lab target registry (policies/lab-targets.yaml) found")
    return load_targets(path)


def build_zap_controller(
    settings: Settings, *, registry: TargetRegistry | None = None
) -> ZapLabController:
    key = settings.zap_key()
    if key is None:
        raise ConfigurationError(
            "no ZAP API key: set ZAP_API_KEY_FILE (e.g. ../../../infra/secrets/zap_api_key.txt)"
        )
    registry = registry or load_registry(settings)
    return ZapLabController(
        ZapClient(settings.zap_api_url, key, timeout_s=settings.zap_timeout_s),
        ZapProxyChannel(
            settings.zap_proxy_url or settings.zap_api_url, timeout_s=settings.zap_timeout_s
        ),
        registry=registry,
        scope=ScopeValidator(registry, RegistryResolver(registry)),
        rate_limiter=RateLimiter(registry),
        audit=AuditLogger(settings.audit_log_path),
        passive_wait_s=settings.zap_passive_wait_s,
    )


def build_active_scan_guard(settings: Settings, registry: TargetRegistry) -> ActiveScanGuard:
    catalogue = load_catalogue(
        settings.safe_catalogue_path, expected_sha256=settings.safe_catalogue_sha256
    )
    gate = LabExecutionGate(
        enabled=settings.lab_execution_enabled,
        attestation_path=settings.security_attestation_path,
        catalogue_sha256=catalogue.sha256,
    )
    return ActiveScanGuard(
        registry,
        gate,
        config_path=find_policy_file("zap-active-scan.yaml", settings.zap_active_scan_config_path),
        expected_sha256=settings.zap_active_scan_config_sha256,
    )
