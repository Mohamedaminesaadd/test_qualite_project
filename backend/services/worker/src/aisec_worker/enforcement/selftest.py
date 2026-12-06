"""Run the security test suite in-process and write the attestation the gate requires.

Uses ``pytest.main`` (no subprocess). The suite lives in ``tests/security`` of
the worker source tree; without it (for example an installed wheel) the
self-test fails closed.
"""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any

from aisec_worker.enforcement.attestation import (
    REQUIRED_MODULES,
    SECURITY_TESTS_DIR,
    WORKER_ROOT,
    SelfTestAttestation,
    enforcement_sha256,
    now_utc,
    tests_sha256,
    write_attestation,
)


class _Collector:
    def __init__(self) -> None:
        self.outcomes: Counter[str] = Counter()
        self.module_passed: Counter[str] = Counter()
        self.module_failed: Counter[str] = Counter()

    def pytest_runtest_logreport(self, report: Any) -> None:
        module = report.nodeid.split("::", 1)[0].rsplit("/", 1)[-1]
        if report.when == "call":
            self.outcomes[report.outcome] += 1
            if report.outcome == "passed":
                self.module_passed[module] += 1
            elif report.outcome == "failed":
                self.module_failed[module] += 1
        elif report.outcome == "failed":  # setup/teardown failure
            self.outcomes["error"] += 1
            self.module_failed[module] += 1
        elif report.outcome == "skipped" and report.when == "setup":
            self.outcomes["skipped"] += 1

    def pytest_collectreport(self, report: Any) -> None:
        if report.outcome == "failed":
            self.outcomes["error"] += 1


def run_selftest(
    *, catalogue_sha256: str, attestation_path: Path, extra_args: list[str] | None = None
) -> SelfTestAttestation:
    import pytest  # dev dependency; imported only for the self-test

    collector = _Collector()
    if SECURITY_TESTS_DIR.is_dir():
        args = [
            str(SECURITY_TESTS_DIR),
            f"--rootdir={WORKER_ROOT}",
            "-c",
            str(WORKER_ROOT / "pyproject.toml"),
            "-p",
            "no:cacheprovider",
            "-p",
            "no:anyio",  # httpx already imported it; avoids a harmless rewrite warning
            "-q",
            *(extra_args or []),
        ]
        exit_code = int(pytest.main(args, plugins=[collector]))
    else:
        exit_code = 4  # usage error: suite missing -> fail closed
    passed_modules = sorted(
        m
        for m in REQUIRED_MODULES
        if collector.module_passed[m] > 0 and collector.module_failed[m] == 0
    )
    attestation = SelfTestAttestation(
        enforcement_sha256=enforcement_sha256(),
        tests_sha256=tests_sha256(),
        catalogue_sha256=catalogue_sha256,
        passed=collector.outcomes["passed"],
        failed=collector.outcomes["failed"],
        errors=collector.outcomes["error"],
        skipped=collector.outcomes["skipped"],
        exit_code=exit_code,
        modules_passed=passed_modules,
        created_at=now_utc(),
    )
    write_attestation(attestation_path, attestation)
    return attestation
