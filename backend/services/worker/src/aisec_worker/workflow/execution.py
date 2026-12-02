"""Execution flow: steps 6-8, startable only after a verified human approval.

    execution_authorization -> test_execution -> result_analysis -> report_generation

``execution_authorization`` is deterministic code: approval decision, plan
hash, expiry, target authorization and a fresh policy check of every test. The
LLM never decides whether, what or where to execute. The Executor agent only
paces requests to an isolated execution service that knows nothing but the
approved test counts. If the agent fails, a deterministic runner takes over;
an authorization refusal is never worked around.
"""

from __future__ import annotations

from collections import Counter
from datetime import UTC

from crewai.flow.flow import Flow, listen, start
from pydantic import PrivateAttr

from aisec_worker.agents.executor import run_executor
from aisec_worker.agents.report_generator import build_report_input, generate_report
from aisec_worker.agents.result_analyzer import analyze_results
from aisec_worker.contracts.execution import ExecutionRequest
from aisec_worker.contracts.findings import ExecutionEvidence, ResultAnalysisInput
from aisec_worker.contracts.test_plan import TestCaseSpec
from aisec_worker.errors import (
    AgentInputError,
    ExecutionNotAuthorizedError,
    ExecutionServiceError,
    PermissionViolationError,
)
from aisec_worker.execution.fallback import run_deterministic_execution
from aisec_worker.workflow.approval import verify_execution
from aisec_worker.workflow.base import CampaignDeps, CampaignStages, add_note
from aisec_worker.workflow.contracts import (
    ScanPhase,
    ScanState,
    SecurityAssessmentReport,
    SecurityFindings,
    TestExecutionResults,
)
from aisec_worker.workflow.evidence import attach_signals
from aisec_worker.workflow.guards import require
from aisec_worker.workflow.stages import run_unit

_PRIORITY_RANK = {"P1": 0, "P2": 1, "P3": 2}


class ExecutionFlow(Flow[ScanState], CampaignStages):
    _deps: CampaignDeps = PrivateAttr()
    _approved: list[TestCaseSpec] = PrivateAttr(default_factory=list)

    def __init__(self, deps: CampaignDeps, **kwargs: object) -> None:
        super().__init__(suppress_flow_events=True, **kwargs)
        self._deps = deps

    @property
    def deps(self) -> CampaignDeps:
        return self._deps

    @property
    def scan_state(self) -> ScanState:
        return self.state

    # -- step 5 (gate) -----------------------------------------------------------------------

    @start()
    def execution_authorization(self) -> None:
        with self.stage("execution_authorization") as record:
            deps, state = self.deps, self.state
            if state.phase is not ScanPhase.AWAITING_APPROVAL:
                raise ExecutionNotAuthorizedError(
                    f"campaign is {state.phase.value}, not awaiting approval"
                )
            require(state.inventory, "inventory")
            decision = deps.store.load_decision(state.scan_id)
            self._approved = verify_execution(
                state,
                request=deps.store.load_request(state.scan_id),
                decision=decision,
                policy=deps.policy(state.inventory.endpoints),
                now=deps.clock(),
            )
            state.approval = decision
            state.phase = ScanPhase.EXECUTING
            add_note(
                record,
                f"approved by {decision.approver if decision else '?'}; "
                f"{len(self._approved)} tests",
            )

    # -- step 6 ------------------------------------------------------------------------------

    @listen(execution_authorization)
    def test_execution(self) -> None:
        with self.stage("test_execution") as record:
            deps, state = self.deps, self.state
            require(state.inventory, "inventory")
            approved = sorted(self._approved, key=lambda t: (_PRIORITY_RANK[t.priority], t.ref))
            counts = dict(Counter(t.priority for t in approved))
            budget = sum(_max_requests(deps, t) for t in approved)
            service = deps.execution_service_factory(state.scan_id, counts, budget)
            request = ExecutionRequest(scan_id=state.scan_id, approved_tests=counts, budget=budget)

            fallback_reason: str | None = None
            outcome = run_unit(
                "test_execution",
                "executor-agent",
                lambda: run_executor(deps.runner, service, request, preflight=False),
                max_attempts=deps.settings.stage_max_attempts,
            )
            record.attempts = outcome.attempts
            if outcome.error is not None:
                error = outcome.error
                # Authorization/service refusals, permission violations and invalid input are
                # final. Only agent/LLM failures fall back (executing without the agent is safe:
                # the service still runs nothing but the approved tests).
                if isinstance(
                    error, ExecutionServiceError | PermissionViolationError | AgentInputError
                ):
                    raise error
                fallback_reason = f"executor agent failed [{error.code}]; deterministic runner used"
                summary = run_deterministic_execution(
                    service, request, batch_size=deps.settings.execution_batch_size
                )
                status, used_agent, tool_calls = service.status(state.scan_id), False, []
            else:
                result = outcome.value
                require(result, "result")
                summary, status, used_agent = result.summary, result.status, result.used_agent
                tool_calls = list(result.tool_calls)

            executed = approved[: min(status.executed, len(approved))]
            raw = deps.evidence_provider.collect(state.scan_id, executed, state.inventory.endpoints)
            evidence = attach_signals(raw, executed)  # deterministic detection step
            state.execution = TestExecutionResults(
                scan_id=state.scan_id,
                summary=summary,
                status=status,
                executed_refs=[t.ref for t in executed],
                evidence=evidence,
                used_agent=used_agent,
                fallback_reason=fallback_reason,
                tool_calls=tool_calls,
                simulated=deps.simulated,
            )
            add_note(record, f"{len(executed)}/{len(approved)} executed")
            if fallback_reason:
                add_note(record, fallback_reason)

    # -- step 7 ------------------------------------------------------------------------------

    @listen(test_execution)
    def result_analysis(self) -> None:
        with self.stage("result_analysis") as record:
            deps, state = self.deps, self.state
            require(state.execution, "execution")
            require(state.inventory, "inventory")
            executed = {t.ref: t for t in self._approved if t.ref in state.execution.executed_refs}
            by_endpoint: dict[str, list[TestCaseSpec]] = {}
            for test in executed.values():
                by_endpoint.setdefault(test.endpoint_ref, []).append(test)
            endpoints = {e.ref: e for e in state.inventory.endpoints}
            tools_ctx = deps.tool_context(
                inventory=state.inventory.endpoints, evidence=state.execution.evidence
            )

            def unit(ref: str):  # type: ignore[no-untyped-def]
                tests = by_endpoint[ref][:15]
                test_refs = {t.ref for t in tests}
                evidence: list[ExecutionEvidence] = [
                    e
                    for e in state.execution.evidence  # type: ignore[union-attr]
                    if (e.kind == "baseline" and e.endpoint_ref == ref) or e.test_ref in test_refs
                ][:40]
                data = ResultAnalysisInput(
                    endpoint=endpoints[ref], test_cases=tests, evidence=evidence
                )
                return run_unit(
                    "result_analysis",
                    ref,
                    lambda: analyze_results(
                        deps.runner, data, tool_context=tools_ctx, preflight=False
                    ),
                    max_attempts=deps.settings.stage_max_attempts,
                )

            refs = sorted(by_endpoint, key=lambda r: int(r[1:]))
            results = self.tolerate(
                record, deps.batch_runner.map(unit, refs), what="endpoint analyses"
            )
            findings = []
            for r in results:  # finding refs are per endpoint; renumber globally
                for v in r.value or []:
                    finding = v.finding.model_copy(update={"ref": f"F{len(findings) + 1:02d}"})
                    findings.append(v.model_copy(update={"finding": finding}))
            state.findings = SecurityFindings(
                scan_id=state.scan_id,
                findings=findings,
                analyzed_endpoints=[r.unit for r in results if r.error is None],
                failed_endpoints=[r.unit for r in results if r.error is not None],
            )
            add_note(record, f"{len(findings)} findings from {len(refs)} endpoints")

    # -- step 8 ------------------------------------------------------------------------------

    @listen(result_analysis)
    def report_generation(self) -> None:
        with self.stage("report_generation") as record:
            deps, state = self.deps, self.state
            require(state.findings, "findings")
            require(state.inventory, "inventory")
            title = f"Security assessment of {deps.scope.target.name}"
            data = build_report_input(
                state.findings.findings,
                report_title=title,
                target_name=deps.scope.target.name,
                scan_id=state.scan_id,
                generated_at=deps.clock().astimezone(UTC),
            )
            outcome = run_unit(
                "report_generation",
                "report",
                lambda: generate_report(deps.runner, data, preflight=False),
                max_attempts=deps.settings.stage_max_attempts,
            )
            record.attempts = outcome.attempts
            if outcome.error is not None:
                raise outcome.error
            report = outcome.value
            require(report, "report")
            state.report = SecurityAssessmentReport(
                scan_id=state.scan_id,
                report_title=title,
                target_name=deps.scope.target.name,
                markdown=report.markdown,
                narrative=report.narrative,
                metrics=data.metrics,
                generated_at=data.generated_at,
            )
            state.phase = ScanPhase.COMPLETED
            add_note(record, f"{data.metrics.reported_findings} reported findings")


def _max_requests(deps: CampaignDeps, test: TestCaseSpec) -> int:
    technique = deps.catalogue.technique(test.technique_id)
    return technique.max_requests if technique else 1
