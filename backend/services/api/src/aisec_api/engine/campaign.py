"""Builds the workflow (CampaignDeps) for one scan from database records, by code.

Scope and authorization come from the target row (re-read on every policy check, so a
revocation takes effect mid-run); the specification is the imported document; the
campaign store is PostgreSQL. Execution depends on the target:

* ``simulated`` (the bundled mock-library demo target): the in-memory execution service
  and the mock lab's evidence. No request is sent anywhere.
* ``lab`` (registered lab targets): the controlled executor, built only when execution
  starts (after the human approval). It refuses unless the lab execution gate is open
  (``LAB_EXECUTION_ENABLED`` plus a current self-test attestation) and the lab's ZAP proxy
  is configured as the last hop (``infra/compose.lab-execution.yml``). Planning (steps
  1-5) works for every target while the gate is closed.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

import httpx
from sqlalchemy.orm import selectinload

from aisec_api.db.models import SecurityScan, Target
from aisec_api.db.session import Database
from aisec_api.engine.store import SqlCampaignStore
from aisec_worker.agents.base import AgentRunner
from aisec_worker.catalogue import load_catalogue
from aisec_worker.config import Settings
from aisec_worker.contracts.findings import ExecutionEvidence
from aisec_worker.contracts.scope import LabScope, LabTarget, TargetAuthorization
from aisec_worker.demo.mock_lab import MOCK_TARGET_ID, mock_evidence_provider
from aisec_worker.errors import ConfigurationError
from aisec_worker.execution import SimulatedExecutionService
from aisec_worker.execution.lab import LabExecutionService, LabRuntime
from aisec_worker.execution.lab_builder import build_lab_runtime
from aisec_worker.policy import AuthorizationSource
from aisec_worker.workflow.base import CampaignDeps
from aisec_worker.workflow.campaign import SecurityTestingCampaign
from aisec_worker.workflow.evidence import EvidenceProvider

AUTH_PROFILES = ("anonymous", "user_a", "user_b")


def target_authorization(target: Target) -> TargetAuthorization:
    return TargetAuthorization(
        authorization_id=target.authorization_id,
        target_id=target.target_id,
        status="approved" if target.active else "revoked",
        valid_from=target.authorized_from,
        valid_until=target.authorized_until,
        allowed_categories=tuple(target.allowed_categories),
        approved_by=target.authorized_by,
    )


class DbAuthorizationSource(AuthorizationSource):
    """Reads the target's authorization from the database on every check."""

    def __init__(self, db: Database, target_pk: int) -> None:
        self.db, self.target_pk = db, target_pk

    def current(self, authorization_id: str) -> TargetAuthorization | None:
        with self.db.sync_session() as session:
            target = session.get(Target, self.target_pk)
            if target is None or target.authorization_id != authorization_id:
                return None
            return target_authorization(target)


class LazyLabRuntime(EvidenceProvider):
    """Builds the lab runtime on first use: execution needs the gate, planning does not."""

    def __init__(self, build: Callable[[], LabRuntime]) -> None:
        self._build = build
        self._runtime: LabRuntime | None = None

    def factory(self, scan_id: str, counts: dict, budget: int) -> LabExecutionService:  # type: ignore[type-arg]
        if self._runtime is None:
            self._runtime = self._build()
        return self._runtime.factory(scan_id, counts, budget)

    def collect(self, scan_id: str, executed: Any, inventory: Any) -> list[ExecutionEvidence]:
        if self._runtime is None:
            raise ConfigurationError("no evidence: lab execution did not start")
        return self._runtime.collect(scan_id, executed, inventory)


def campaign_settings(settings: Settings, options: dict[str, Any]) -> Settings:
    update = {
        k: v
        for k, v in options.items()
        if k in ("campaign_max_endpoints", "campaign_tests_per_endpoint")
    }
    return settings.model_copy(update=update)


def build_campaign(
    db: Database,
    scan_pk: int,
    *,
    runner: AgentRunner,
    clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    lab_transport: httpx.BaseTransport | None = None,
) -> SecurityTestingCampaign:
    settings = runner.settings
    catalogue = load_catalogue(
        settings.safe_catalogue_path, expected_sha256=settings.safe_catalogue_sha256
    )
    store = SqlCampaignStore(db.sync_session)
    with db.sync_session() as session:
        scan = session.get(
            SecurityScan,
            scan_pk,
            options=[selectinload(SecurityScan.target), selectinload(SecurityScan.specification)],
        )
        if scan is None:
            raise ConfigurationError(f"scan {scan_pk} not found")
        target, spec = scan.target, scan.specification
        scope = LabScope(
            scan_id=scan.scan_id,
            target=LabTarget(
                target_id=target.target_id,
                name=target.name,
                hosts=tuple(target.registration.get("allowed_hosts", ())),
            ),
            authorization=target_authorization(target),
            auth_profiles=AUTH_PROFILES,
        )
        mode, target_id, target_pk = target.execution_mode, target.target_id, target.id
        spec_bytes, spec_name = spec.content.encode("utf-8"), spec.name

    if mode == "simulated" and target_id == MOCK_TARGET_ID:

        def factory(sid: str, counts: dict, budget: int) -> SimulatedExecutionService:  # type: ignore[type-arg]
            return SimulatedExecutionService(
                scan_id=sid, approved=dict(counts), budget=max(budget, 1)
            )

        evidence: EvidenceProvider = mock_evidence_provider()
        simulated = True
    else:
        lazy = LazyLabRuntime(
            lambda: build_lab_runtime(
                settings,
                target_id=target_id,
                spec=spec_bytes,
                store=store,
                catalogue=catalogue,
                clock=clock,
                transport=lab_transport,
            )
        )
        factory, evidence, simulated = lazy.factory, lazy, False  # type: ignore[assignment]

    deps = CampaignDeps(
        runner=runner,
        catalogue=catalogue,
        scope=scope,
        authorizations=DbAuthorizationSource(db, target_pk),
        spec=spec_bytes,
        spec_name=spec_name,
        store=store,
        execution_service_factory=factory,
        evidence_provider=evidence,
        simulated=simulated,
        clock=clock,
    )
    return SecurityTestingCampaign(deps)
