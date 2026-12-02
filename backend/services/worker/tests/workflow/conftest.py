"""Harness for complete-workflow tests: real CrewAI Flows and crews, mock brain, mock lab."""

from __future__ import annotations

import os
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

import pytest

from aisec_worker.agents.base import AgentRunner
from aisec_worker.catalogue import load_catalogue
from aisec_worker.config import OllamaSettings, load_settings
from aisec_worker.demo.mock_lab import mock_evidence_provider, mock_scope, mock_spec
from aisec_worker.execution import SimulatedExecutionService
from aisec_worker.llm.factory import LLMFactory
from aisec_worker.policy import StaticAuthorizationSource
from aisec_worker.workflow.base import CampaignDeps
from aisec_worker.workflow.campaign import SecurityTestingCampaign
from aisec_worker.workflow.stages import BatchRunner, SequentialBatchRunner
from aisec_worker.workflow.store import CampaignStore, InMemoryCampaignStore
from support.fake_llm import ScriptedLLM, ScriptedProvider
from support.mock_brain import MockCrewBrain

_PREFIXES = ("OLLAMA_", "LOG_", "APP_ENV", "LLM_PROVIDER", "GUARDRAIL_", "AGENT_MAX", "CAMPAIGN_")


@pytest.fixture(autouse=True)
def hermetic_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Any) -> None:
    for key in list(os.environ):
        if key.startswith(_PREFIXES):
            monkeypatch.delenv(key, raising=False)
    monkeypatch.chdir(tmp_path)


@dataclass
class Harness:
    campaign: SecurityTestingCampaign
    deps: CampaignDeps
    brain: MockCrewBrain
    llm: ScriptedLLM
    authorizations: StaticAuthorizationSource
    services: list[SimulatedExecutionService] = field(default_factory=list)
    now: list[datetime] = field(default_factory=list)

    def plan(self):  # type: ignore[no-untyped-def]
        return self.campaign.plan()

    def approve(self, approver: str = "alice.secops", **kw: Any):  # type: ignore[no-untyped-def]
        request = self.deps.store.load_request(self.campaign.scan_id)
        assert request is not None
        kw.setdefault("plan_sha256", request.plan_sha256)
        return self.campaign.approve(approver=approver, **kw)

    def advance(self, **delta: float) -> None:
        from datetime import timedelta

        self.now[0] = self.now[0] + timedelta(**delta)


@pytest.fixture
def make_harness() -> Callable[..., Harness]:
    def _make(
        scan_id: str = "scan-wf-001",
        *,
        brain: MockCrewBrain | None = None,
        store: CampaignStore | None = None,
        batch_runner: BatchRunner | None = None,
        use_tools: bool = False,
        **settings: Any,
    ) -> Harness:
        now = [datetime(2026, 12, 2, 9, 0, tzinfo=UTC)]
        brain = brain or MockCrewBrain()
        llm = ScriptedLLM(model="scripted:test")
        llm.responder = brain
        base = load_settings(ollama=OllamaSettings(model="scripted:test"))
        if settings:
            base = base.model_copy(update=settings)
        runner = AgentRunner(base, LLMFactory(ScriptedProvider(llm), default_model="scripted:test"))
        scope = mock_scope(scan_id, now=now[0])
        authorizations = StaticAuthorizationSource(scope.authorization)
        services: list[SimulatedExecutionService] = []

        def service_factory(sid: str, counts: dict, budget: int) -> SimulatedExecutionService:
            service = SimulatedExecutionService(
                scan_id=sid, approved=dict(counts), budget=max(budget, 1)
            )
            services.append(service)
            return service

        deps = CampaignDeps(
            runner=runner,
            catalogue=load_catalogue(),
            scope=scope,
            authorizations=authorizations,
            spec=mock_spec(),
            spec_name="mock-library-api.yaml",
            store=store or InMemoryCampaignStore(),
            execution_service_factory=service_factory,
            evidence_provider=mock_evidence_provider(),
            batch_runner=batch_runner or SequentialBatchRunner(),
            use_tools=use_tools,
            clock=lambda: now[0],
        )
        return Harness(
            SecurityTestingCampaign(deps), deps, brain, llm, authorizations, services, now
        )

    return _make
