"""Planning flow: steps 1-5 of the campaign, ending at the human approval gate.

    preflight -> reconnaissance -> risk_analysis -> test_design
              -> payload_validation -> policy_gate -> approval_request

Each step is a CrewAI Flow method listening to its predecessor; agent steps run
the agents' own single-agent crews (sequential process) with typed inputs built
from the previous stage's typed output. Nothing in this flow can execute a test.
"""

from __future__ import annotations

import hashlib

from crewai.flow.flow import Flow, listen, start
from pydantic import PrivateAttr

from aisec_worker.agents.payload_validator import validate_test_plan
from aisec_worker.agents.recon import RECON
from aisec_worker.agents.security_analyst import assess_risks
from aisec_worker.agents.test_designer import design_tests
from aisec_worker.contracts.analysis import EndpointRisk, SecurityAnalysisInput
from aisec_worker.contracts.recon import APIInventory, InventoryEndpoint, ReconInput
from aisec_worker.contracts.test_plan import TestCaseSpec, TestDesignInput
from aisec_worker.contracts.validation import FinalValidation, PayloadValidationInput
from aisec_worker.errors import ConfigurationError, ExecutionNotAuthorizedError
from aisec_worker.openapi import parse_openapi
from aisec_worker.workflow.approval import build_request
from aisec_worker.workflow.base import CampaignDeps, CampaignStages, add_note
from aisec_worker.workflow.contracts import (
    PolicyGateResult,
    ScanPhase,
    ScanState,
    SecurityRiskAssessment,
    TestScenarioCollection,
    ValidatedTestCollection,
)
from aisec_worker.workflow.guards import require
from aisec_worker.workflow.stages import chunks, run_unit

_PRIORITY_RANK = {"P1": 0, "P2": 1, "P3": 2}


class PlanningFlow(Flow[ScanState], CampaignStages):
    _deps: CampaignDeps = PrivateAttr()

    def __init__(self, deps: CampaignDeps, **kwargs: object) -> None:
        super().__init__(suppress_flow_events=True, **kwargs)
        self._deps = deps

    @property
    def deps(self) -> CampaignDeps:
        return self._deps

    @property
    def scan_state(self) -> ScanState:
        return self.state

    # -- step 0 ------------------------------------------------------------------------------

    @start()
    def preflight(self) -> None:
        with self.stage("preflight") as record:
            deps, state = self.deps, self.state
            if state.scan_id != deps.scope.scan_id:
                raise ConfigurationError("scan_id does not match the lab scope")
            _auth, inactive = deps.policy([]).current_authorization()
            if inactive:
                raise ExecutionNotAuthorizedError(f"cannot plan a campaign: {inactive}")
            state.target_id = deps.scope.target.target_id
            state.spec_name = deps.spec_name
            state.spec_sha256 = hashlib.sha256(deps.spec).hexdigest()
            state.phase = ScanPhase.PLANNING
            add_note(record, f"target {state.target_id}, catalogue {deps.catalogue.version}")

    # -- step 1 ------------------------------------------------------------------------------

    @listen(preflight)
    def reconnaissance(self) -> None:
        with self.stage("reconnaissance") as record:
            deps, state = self.deps, self.state
            digest = parse_openapi(deps.spec, max_bytes=deps.settings.openapi_max_bytes)
            batches = digest.batches(deps.settings.recon_batch_size)
            tools_ctx = deps.tool_context()

            def unit(item: tuple[int, object]):  # type: ignore[no-untyped-def]
                index, batch = item
                return run_unit(
                    "reconnaissance",
                    f"batch-{index + 1}",
                    lambda: (
                        deps.runner.run(
                            RECON,
                            ReconInput(source_name=deps.spec_name, digest=batch),
                            tools=_toolkit("recon", tools_ctx),
                            preflight=index == 0,
                        ).output
                    ),
                    max_attempts=deps.settings.stage_max_attempts,
                )

            results = self.tolerate(
                record, deps.batch_runner.map(unit, list(enumerate(batches))), what="recon batches"
            )
            endpoints = [e for r in results if r.value for e in r.value.endpoints]
            endpoints.sort(key=lambda e: int(e.ref[1:]))
            observations: list[str] = []
            for r in results:
                for o in r.value.observations if r.value else []:
                    if o not in observations:
                        observations.append(o)
            state.inventory = APIInventory(endpoints=endpoints, observations=observations[:8])
            add_note(record, f"{len(endpoints)} endpoints")

    # -- step 2 ------------------------------------------------------------------------------

    @listen(reconnaissance)
    def risk_analysis(self) -> None:
        with self.stage("risk_analysis") as record:
            deps, state = self.deps, self.state
            require(state.inventory, "inventory")
            batches = chunks(state.inventory.endpoints, deps.settings.analysis_batch_size)
            tools_ctx = deps.tool_context(inventory=state.inventory.endpoints)

            def unit(item: tuple[int, list[InventoryEndpoint]]):  # type: ignore[no-untyped-def]
                index, batch = item
                return run_unit(
                    "risk_analysis",
                    f"batch-{index + 1}",
                    lambda: assess_risks(
                        deps.runner,
                        SecurityAnalysisInput(endpoints=batch),
                        tool_context=tools_ctx,
                        preflight=False,
                    ),
                    max_attempts=deps.settings.stage_max_attempts,
                )

            results = self.tolerate(
                record,
                deps.batch_runner.map(unit, list(enumerate(batches))),
                what="analysis batches",
            )
            state.risk_assessment = SecurityRiskAssessment(
                scan_id=state.scan_id,
                risks=[risk for r in results if r.value for risk in r.value.risks],
                summaries=[r.value.summary for r in results if r.value],
                batches=len(batches),
                failed_batches=[r.unit for r in results if r.error],
            )
            add_note(record, f"{len(state.risk_assessment.risks)} risks")

    # -- step 3 ------------------------------------------------------------------------------

    @listen(risk_analysis)
    def test_design(self) -> None:
        with self.stage("test_design") as record:
            deps, state = self.deps, self.state
            require(state.inventory, "inventory")
            require(state.risk_assessment, "risk_assessment")
            risks = state.risk_assessment.risks
            selected = _select_endpoints(
                state.inventory.endpoints, risks, deps.settings.campaign_max_endpoints
            )
            if not selected:
                state.scenarios = TestScenarioCollection(
                    scan_id=state.scan_id, test_cases=[], endpoints_selected=[], batches=0
                )
                add_note(record, "no risks, nothing to test")
                return
            categories = {r.category for r in risks if r.endpoint_ref in {e.ref for e in selected}}
            techniques = [
                v for v in deps.catalogue.views() if v.category in categories
            ] or deps.catalogue.views()
            batches = chunks(selected, deps.settings.analysis_batch_size)
            tools_ctx = deps.tool_context(inventory=state.inventory.endpoints)

            def unit(item: tuple[int, list[InventoryEndpoint]]):  # type: ignore[no-untyped-def]
                index, batch = item
                refs = {e.ref for e in batch}
                data = TestDesignInput(
                    endpoints=batch,
                    risks=[r for r in risks if r.endpoint_ref in refs],
                    techniques=techniques,
                    auth_profiles=list(deps.scope.auth_profiles),
                    max_tests_per_endpoint=deps.settings.campaign_tests_per_endpoint,
                )
                return run_unit(
                    "test_design",
                    f"batch-{index + 1}",
                    lambda: design_tests(
                        deps.runner, deps.catalogue, data, tool_context=tools_ctx, preflight=False
                    ),
                    max_attempts=deps.settings.stage_max_attempts,
                )

            results = self.tolerate(
                record, deps.batch_runner.map(unit, list(enumerate(batches))), what="design batches"
            )
            tests: list[TestCaseSpec] = []
            for r in results:  # renumber refs globally: each batch starts at TC01
                for test in r.value.test_cases if r.value else []:
                    tests.append(test.model_copy(update={"ref": f"TC{len(tests) + 1:02d}"}))
            state.scenarios = TestScenarioCollection(
                scan_id=state.scan_id,
                test_cases=tests,
                endpoints_selected=[e.ref for e in selected],
                batches=len(batches),
                failed_batches=[r.unit for r in results if r.error],
            )
            add_note(record, f"{len(tests)} scenarios for {len(selected)} endpoints")

    # -- step 4 ------------------------------------------------------------------------------

    @listen(test_design)
    def payload_validation(self) -> None:
        with self.stage("payload_validation") as record:
            deps, state = self.deps, self.state
            require(state.inventory, "inventory")
            require(state.scenarios, "scenarios")
            tests = state.scenarios.test_cases
            decisions: list[FinalValidation] = []
            policy = deps.policy(state.inventory.endpoints)
            tools_ctx = deps.tool_context(inventory=state.inventory.endpoints)
            for index, chunk in enumerate(chunks(tests, 20)):
                used = {t.technique_id for t in chunk}
                data = PayloadValidationInput(
                    test_cases=chunk,
                    endpoints=[
                        e
                        for e in state.inventory.endpoints
                        if e.ref in {t.endpoint_ref for t in chunk}
                    ]
                    or state.inventory.endpoints,
                    techniques=deps.catalogue.views(used) or deps.catalogue.views(),
                    auth_profiles=list(deps.scope.auth_profiles),
                )
                result = run_unit(
                    "payload_validation",
                    f"chunk-{index + 1}",
                    lambda data=data: validate_test_plan(
                        deps.runner,
                        deps.catalogue,
                        data,
                        policy=policy,
                        tool_context=tools_ctx,
                        preflight=False,
                    ),
                    max_attempts=deps.settings.stage_max_attempts,
                )
                record.attempts = max(record.attempts, result.attempts)
                if result.error is not None:  # validation is never skipped: fail closed
                    raise result.error
                decisions.extend(result.value.decisions)  # type: ignore[union-attr]
            approved_refs = {d.test_ref for d in decisions if d.status == "approved"}
            state.validated = ValidatedTestCollection(
                scan_id=state.scan_id,
                decisions=decisions,
                approved=[t for t in tests if t.ref in approved_refs],
                catalogue_id=deps.catalogue.id,
                catalogue_version=deps.catalogue.version,
                catalogue_sha256=deps.catalogue.sha256,
            )
            add_note(
                record,
                f"{len(approved_refs)} approved, {len(state.validated.refs('rejected'))} rejected, "
                f"{len(state.validated.refs('needs_human_review'))} need review",
            )

    # -- step 5 ------------------------------------------------------------------------------

    @listen(payload_validation)
    def policy_gate(self) -> None:
        with self.stage("policy_gate") as record:
            deps, state = self.deps, self.state
            require(state.inventory, "inventory")
            require(state.validated, "validated")
            policy = deps.policy(state.inventory.endpoints)
            target_id = deps.scope.target.target_id
            decisions = [
                policy.check(target_id=target_id, test=t) for t in state.validated.approved
            ]
            allowed = {d.test_ref for d in decisions if d.allowed}
            state.policy_gate = PolicyGateResult(
                scan_id=state.scan_id,
                target_id=target_id,
                authorization_id=deps.scope.authorization.authorization_id,
                decisions=decisions,
                executable=[t for t in state.validated.approved if t.ref in allowed],
                blocked_refs=[d.test_ref for d in decisions if not d.allowed],
            )
            add_note(
                record, f"{len(allowed)} executable, {len(state.policy_gate.blocked_refs)} blocked"
            )

    @listen(policy_gate)
    def approval_request(self) -> None:
        with self.stage("approval_request") as record:
            deps, state = self.deps, self.state
            require(state.policy_gate, "policy_gate")
            if not state.policy_gate.executable:
                state.phase = ScanPhase.NOTHING_TO_EXECUTE
                add_note(record, "no executable tests; no approval needed")
                return
            request = build_request(
                state,
                target_name=deps.scope.target.name,
                now=deps.clock(),
                ttl_hours=deps.settings.approval_ttl_hours,
            )
            deps.store.save_request(request)
            state.approval_request = request
            state.phase = ScanPhase.AWAITING_APPROVAL
            add_note(record, f"awaiting human approval of plan {request.plan_sha256[:12]}")


def _select_endpoints(
    endpoints: list[InventoryEndpoint], risks: list[EndpointRisk], limit: int
) -> list[InventoryEndpoint]:
    """Endpoints with risks, most urgent first (best priority, then number of risks)."""
    ranked: dict[str, tuple[int, int]] = {}
    for risk in risks:
        best, count = ranked.get(risk.endpoint_ref, (9, 0))
        ranked[risk.endpoint_ref] = (min(best, _PRIORITY_RANK[risk.priority]), count + 1)
    order = sorted(ranked, key=lambda ref: (ranked[ref][0], -ranked[ref][1], int(ref[1:])))
    by_ref = {e.ref: e for e in endpoints}
    return [by_ref[ref] for ref in order if ref in by_ref][:limit]


def _toolkit(agent_key: str, ctx):  # type: ignore[no-untyped-def]
    from aisec_worker.agents.base import toolkit_for

    return toolkit_for(agent_key, ctx)
