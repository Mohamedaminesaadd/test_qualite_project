"""Builds the workflow (CampaignDeps) for one scan from database records, by code.

Scope and authorization come from the target row (re-read on every policy check, so a
revocation takes effect mid-run); the specification is the imported document; the
campaign store is PostgreSQL. Execution depends on the target:

* ``simulated`` (the bundled mock-library demo target): the in-memory execution service
  and the mock lab's evidence. No request is sent anywhere.
* ``lab`` (registered lab targets): refused unless the lab execution gate is open, and
  then still refused here, because real lab traffic must go through the execution
  gateway (docs/SECURITY.md). Planning (steps 1-5) works for every target.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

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
from aisec_worker.enforcement import LabExecutionDisabled, LabExecutionGate
from aisec_worker.errors import ConfigurationError
from aisec_worker.execution import SimulatedExecutionService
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


class _RefusingEvidence(EvidenceProvider):
    def collect(self, scan_id: str, executed: Any, inventory: Any) -> list[ExecutionEvidence]:
        raise ConfigurationError("no evidence: lab execution is not available")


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
) -> SecurityTestingCampaign:
    settings = runner.settings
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
        gate = LabExecutionGate(
            enabled=settings.lab_execution_enabled,
            attestation_path=settings.security_attestation_path,
            catalogue_sha256=load_catalogue(settings.safe_catalogue_path).sha256,
        )

        def factory(sid: str, counts: dict, budget: int) -> SimulatedExecutionService:  # type: ignore[type-arg]
            gate.check()  # LAB-DISABLED / LAB-NO-ATTESTATION / ...
            raise LabExecutionDisabled(
                "LAB-NO-GATEWAY",
                "lab execution must go through the execution gateway, which is not deployed",
            )

        evidence = _RefusingEvidence()
        simulated = False

    deps = CampaignDeps(
        runner=runner,
        catalogue=load_catalogue(
            settings.safe_catalogue_path, expected_sha256=settings.safe_catalogue_sha256
        ),
        scope=scope,
        authorizations=DbAuthorizationSource(db, target_pk),
        spec=spec_bytes,
        spec_name=spec_name,
        store=SqlCampaignStore(db.sync_session),
        execution_service_factory=factory,
        evidence_provider=evidence,
        simulated=simulated,
        clock=clock,
    )
    return SecurityTestingCampaign(deps)
