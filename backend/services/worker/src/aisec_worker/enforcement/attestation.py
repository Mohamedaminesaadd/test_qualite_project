"""LabExecutionGate: laboratory execution stays off until the security suite has passed.

Real network execution needs **both**:

1. ``LAB_EXECUTION_ENABLED=true`` (an operator decision), and
2. a self-test attestation written by ``aisec-worker security selftest`` that
   records **zero** failures and errors in the security suite, covers every
   required test module, and matches the *current* enforcement code and safe
   testing catalogue (SHA-256 fingerprints). Editing any enforcement module, any
   security test or the catalogue invalidates the attestation until the suite
   is run again.

The gate is checked when the controlled executor is created and again for each
campaign. It is a safety interlock against running unverified enforcement
code, not a defence against someone with write access to this host.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from aisec_worker.enforcement.errors import LabExecutionDisabled

ENFORCEMENT_DIR = Path(__file__).resolve().parent
WORKER_ROOT = ENFORCEMENT_DIR.parents[2]  # .../services/worker
SECURITY_TESTS_DIR = WORKER_ROOT / "tests" / "security"
# The suite must contain (and pass) tests for each of these concerns.
REQUIRED_MODULES = (
    "test_unauthorized_targets.py",
    "test_ssrf.py",
    "test_redirects.py",
    "test_request_policy.py",
    "test_payload_policy.py",
    "test_rate_limit.py",
    "test_audit_and_credentials.py",
    "test_controlled_executor.py",
    "test_docker_isolation.py",
    "test_enforcement_purity.py",
    "test_zap_scope.py",
)


def _digest(files: list[Path]) -> str:
    h = hashlib.sha256()
    for path in files:
        h.update(f"{path.parent.name}/{path.name}\0".encode())
        h.update(hashlib.sha256(path.read_bytes()).digest())
    return h.hexdigest()


def enforcement_sha256() -> str:
    """SHA-256 over the enforcement package: the code that actually runs."""
    return _digest(sorted(ENFORCEMENT_DIR.glob("*.py")))


def tests_sha256() -> str | None:
    """SHA-256 over the security suite, or None where it is not installed (container images)."""
    if not SECURITY_TESTS_DIR.is_dir():
        return None
    return _digest(sorted(SECURITY_TESTS_DIR.glob("*.py")))


def enforcement_fingerprint() -> str:
    """Combined fingerprint (enforcement code + security tests), for display."""
    return hashlib.sha256(f"{enforcement_sha256()}:{tests_sha256()}".encode()).hexdigest()


class SelfTestAttestation(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    enforcement_sha256: str
    tests_sha256: str | None
    catalogue_sha256: str
    passed: int = Field(ge=0)
    failed: int = Field(ge=0)
    errors: int = Field(ge=0)
    skipped: int = Field(ge=0)
    exit_code: int
    modules_passed: list[str]
    created_at: datetime

    @property
    def missing_modules(self) -> list[str]:
        return [m for m in REQUIRED_MODULES if m not in self.modules_passed]

    @property
    def ok(self) -> bool:
        return (
            self.exit_code == 0
            and self.failed == 0
            and self.errors == 0
            and not self.missing_modules
        )


def write_attestation(path: Path, attestation: SelfTestAttestation) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(attestation.model_dump_json(indent=2), encoding="utf-8")
    tmp.replace(path)


def read_attestation(path: Path) -> SelfTestAttestation | None:
    if not path.is_file():
        return None
    try:
        return SelfTestAttestation.model_validate(json.loads(path.read_text(encoding="utf-8")))
    except (ValueError, ValidationError):
        return None


class LabExecutionGate:
    def __init__(self, *, enabled: bool, attestation_path: Path, catalogue_sha256: str) -> None:
        self.enabled = enabled
        self.attestation_path = attestation_path
        self.catalogue_sha256 = catalogue_sha256

    def check(self) -> SelfTestAttestation:
        if not self.enabled:
            raise LabExecutionDisabled(
                "LAB-DISABLED", "laboratory execution is disabled (LAB_EXECUTION_ENABLED)"
            )
        attestation = read_attestation(self.attestation_path)
        if attestation is None:
            raise LabExecutionDisabled(
                "LAB-NO-ATTESTATION", "no valid security self-test attestation found"
            )
        if not attestation.ok:
            missing = (
                f"; missing {attestation.missing_modules}" if attestation.missing_modules else ""
            )
            raise LabExecutionDisabled(
                "LAB-SELFTEST-FAILED",
                f"security self-test did not pass ({attestation.failed} failed, "
                f"{attestation.errors} errors{missing})",
            )
        if attestation.enforcement_sha256 != enforcement_sha256():
            raise LabExecutionDisabled(
                "LAB-ATTESTATION-STALE", "enforcement code changed since the last self-test"
            )
        current_tests = tests_sha256()  # absent in container images: the code check suffices
        if current_tests is not None and attestation.tests_sha256 != current_tests:
            raise LabExecutionDisabled(
                "LAB-ATTESTATION-STALE", "the security tests changed since the last self-test"
            )
        if attestation.catalogue_sha256 != self.catalogue_sha256:
            raise LabExecutionDisabled(
                "LAB-CATALOGUE-CHANGED", "the safe testing catalogue changed since the self-test"
            )
        return attestation

    def status(self) -> tuple[bool, str]:
        try:
            att = self.check()
        except LabExecutionDisabled as exc:
            return False, exc.message
        return True, f"enabled; self-test passed {att.passed} tests at {att.created_at.isoformat()}"


def now_utc() -> datetime:
    return datetime.now(UTC)
