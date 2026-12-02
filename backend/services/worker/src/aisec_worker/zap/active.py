"""Active scanning: disabled by default; needs a separately reviewed laboratory configuration.

An ``ActiveScanPermit`` is issued only when **all** of these hold (checked in this order):

1. the configuration file exists and ``enabled: true``           ``ZAP-ASCAN-DISABLED``
2. its SHA-256 is pinned (``ZAP_ACTIVE_SCAN_CONFIG_SHA256``) and
   matches: the reviewer pins the exact content they reviewed    ``ZAP-ASCAN-NOT-PINNED`` /
                                                                 ``ZAP-ASCAN-CONFIG-CHANGED``
3. it names a human reviewer and a review date                   ``ZAP-ASCAN-NOT-REVIEWED``
4. it has not expired, and expires at most 30 days after review  ``ZAP-ASCAN-EXPIRED``
5. the target is listed in it and registered as a lab target     ``ZAP-ASCAN-TARGET-NOT-APPROVED``
6. the person starting the scan is a named human                 ``ZAP-ASCAN-APPROVER``
7. the lab execution gate is open (security self-test passed and
   LAB_EXECUTION_ENABLED=true)                                   ``LAB-*``

The policy itself is bounded: attack strength LOW or MEDIUM, at most 2 threads per host,
a minimum delay between requests, and hard per-rule and per-scan time limits. ZAP is
switched to *protected* mode for the scan (it refuses to attack anything outside the
context's scope) and back to *safe* mode afterwards.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import date, timedelta
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from aisec_worker.enforcement.approval import AGENT_IDENTITIES
from aisec_worker.enforcement.attestation import LabExecutionGate
from aisec_worker.enforcement.errors import EnforcementViolation, LabExecutionDisabled
from aisec_worker.enforcement.targets import TargetRegistry
from aisec_worker.zap.client import ActiveScanPermit

MAX_VALIDITY_DAYS = 30
_HUMAN = re.compile(r"^[A-Za-z][A-Za-z0-9 ._@\-]{1,99}$")


class ActiveScanNotAllowed(EnforcementViolation):
    code = "zap_active_scan_not_allowed"
    default_hint = (
        "Active scanning is disabled by default. It needs a reviewed, pinned "
        "policies/zap-active-scan.yaml (see docs/LAB.md, 'Active scanning')."
    )


class ActiveScanPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    attack_strength: Literal["LOW", "MEDIUM"] = "LOW"
    alert_threshold: Literal["LOW", "MEDIUM", "HIGH"] = "MEDIUM"
    max_rule_duration_minutes: int = Field(default=5, ge=1, le=10)
    max_scan_duration_minutes: int = Field(default=30, ge=1, le=60)
    threads_per_host: int = Field(default=1, ge=1, le=2)
    delay_ms: int = Field(default=250, ge=100, le=5000)
    disabled_scanner_ids: tuple[int, ...] = Field(default=(), max_length=200)


class ActiveScanConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    enabled: bool = False
    reviewed_by: str | None = None
    reviewed_on: date | None = None
    expires_on: date | None = None
    targets: tuple[str, ...] = ()
    policy: ActiveScanPolicy = ActiveScanPolicy()
    notes: str = Field(default="", max_length=1000)


@dataclass(frozen=True)
class ActiveScanAuthorization:
    target_id: str
    approver: str
    reviewed_by: str
    config_sha256: str
    policy: ActiveScanPolicy
    permit: ActiveScanPermit


def _deny(rule: str, message: str) -> ActiveScanNotAllowed:
    return ActiveScanNotAllowed(rule, message)


def _is_human(name: str | None) -> bool:
    return (
        bool(name)
        and bool(_HUMAN.fullmatch(name or ""))
        and ((name or "").strip().lower() not in AGENT_IDENTITIES)
    )


class ActiveScanGuard:
    def __init__(
        self,
        registry: TargetRegistry,
        gate: LabExecutionGate | None,
        *,
        config_path: Path | None,
        expected_sha256: str | None,
        today: Callable[[], date] = date.today,
    ) -> None:
        self.registry = registry
        self.gate = gate
        self.config_path = config_path
        self.expected_sha256 = expected_sha256
        self.today = today

    def load(self) -> tuple[ActiveScanConfig, str]:
        if self.config_path is None or not self.config_path.is_file():
            raise _deny("ZAP-ASCAN-DISABLED", "no active-scan configuration (disabled by default)")
        data = self.config_path.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        try:
            document = yaml.safe_load(data) or {}
            config = ActiveScanConfig.model_validate(document.get("active_scan", {}))
        except (yaml.YAMLError, ValidationError, AttributeError) as exc:
            raise _deny(
                "ZAP-ASCAN-CONFIG-INVALID", f"invalid active-scan configuration: {exc}"
            ) from exc
        return config, digest

    def authorize(self, target_id: str, *, approver: str) -> ActiveScanAuthorization:
        config, digest = self.load()
        if not config.enabled:
            raise _deny(
                "ZAP-ASCAN-DISABLED", "active scanning is disabled in the lab configuration"
            )
        if not self.expected_sha256:
            raise _deny(
                "ZAP-ASCAN-NOT-PINNED",
                "the reviewed configuration is not pinned (ZAP_ACTIVE_SCAN_CONFIG_SHA256)",
            )
        if digest != self.expected_sha256:
            raise _deny(
                "ZAP-ASCAN-CONFIG-CHANGED",
                "the active-scan configuration differs from the reviewed, pinned content",
            )
        if not _is_human(config.reviewed_by) or config.reviewed_on is None:
            raise _deny("ZAP-ASCAN-NOT-REVIEWED", "the configuration names no human reviewer/date")
        today = self.today()
        if config.expires_on is None or today > config.expires_on:
            raise _deny("ZAP-ASCAN-EXPIRED", "the active-scan configuration has expired")
        if config.expires_on > config.reviewed_on + timedelta(days=MAX_VALIDITY_DAYS):
            raise _deny(
                "ZAP-ASCAN-EXPIRED", f"reviews are valid for at most {MAX_VALIDITY_DAYS} days"
            )
        if target_id not in config.targets or target_id not in self.registry:
            raise _deny(
                "ZAP-ASCAN-TARGET-NOT-APPROVED",
                f"{target_id!r} is not an approved, registered active-scan target",
            )
        if not _is_human(approver):
            raise _deny("ZAP-ASCAN-APPROVER", "active scans must be started by a named human")
        if self.gate is None:
            raise LabExecutionDisabled("LAB-NO-GATE", "active scanning requires the lab gate")
        self.gate.check()
        permit = ActiveScanPermit(target_id=target_id, config_sha256=digest, _issuer=self)
        return ActiveScanAuthorization(
            target_id=target_id,
            approver=approver,
            reviewed_by=config.reviewed_by or "",
            config_sha256=digest,
            policy=config.policy,
            permit=permit,
        )
