"""Typed artefacts of the security testing campaign.

Every stage hands the next one a Pydantic model, never free text. All artefacts
carry the ``scan_id``. ``ScanState`` is the CrewAI Flow state: it accumulates
the artefacts plus a record of every stage, and is persisted after each stage
so a campaign survives the pause for human approval (and process restarts).
"""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from aisec_worker.contracts.analysis import EndpointRisk
from aisec_worker.contracts.common import Priority
from aisec_worker.contracts.execution import ExecutionStatus, ExecutionSummary
from aisec_worker.contracts.findings import ExecutionEvidence, VerifiedFinding
from aisec_worker.contracts.recon import APIInventory
from aisec_worker.contracts.report import ReportMetrics, ReportNarrative
from aisec_worker.contracts.test_plan import TestCaseSpec
from aisec_worker.contracts.validation import FinalValidation
from aisec_worker.policy.security_policy import PolicyDecision

SCAN_ID_PATTERN = r"^[A-Za-z0-9_\-]{1,64}$"
APPROVER_PATTERN = r"^[A-Za-z0-9._@\-]{2,100}$"


class _Artifact(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scan_id: str = Field(pattern=SCAN_ID_PATTERN)


class SecurityRiskAssessment(_Artifact):
    """Step 2: OWASP API Top 10 (2023) risks for the inventory (all batches merged)."""

    risks: list[EndpointRisk]
    summaries: list[str]
    batches: int
    failed_batches: list[str] = Field(default_factory=list)


class TestScenarioCollection(_Artifact):
    """Step 3: proposed test scenarios (refs renumbered globally across batches)."""

    __test__ = False  # not a pytest class

    test_cases: list[TestCaseSpec]
    endpoints_selected: list[str]
    batches: int
    failed_batches: list[str] = Field(default_factory=list)


class ValidatedTestCollection(_Artifact):
    """Step 4: catalogue + policy decisions and the Payload Validator's review."""

    decisions: list[FinalValidation]
    approved: list[TestCaseSpec]
    catalogue_id: str
    catalogue_version: str
    catalogue_sha256: str

    def refs(self, status: str) -> list[str]:
        return [d.test_ref for d in self.decisions if d.status == status]


class PolicyGateResult(_Artifact):
    """Step 5: the deterministic security policy re-validates target and scenarios."""

    target_id: str
    authorization_id: str
    decisions: list[PolicyDecision]
    executable: list[TestCaseSpec]
    blocked_refs: list[str]


class ApprovalRequest(_Artifact):
    """What a human is asked to approve: exactly this plan (bound by its hash)."""

    target_id: str
    target_name: str
    authorization_id: str
    plan_sha256: str
    test_refs: list[str]
    counts_by_priority: dict[Priority, int]
    categories: list[str]
    endpoints: list[str]
    requested_at: datetime
    expires_at: datetime


class ApprovalDecision(_Artifact):
    plan_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    decision: Literal["approved", "rejected"]
    approver: str = Field(pattern=APPROVER_PATTERN, description="Human identity of the approver.")
    decided_at: datetime
    comment: str = Field(default="", max_length=500)


class TestExecutionResults(_Artifact):
    """Step 6: outcome of execution through the isolated testing service."""

    __test__ = False

    summary: ExecutionSummary
    status: ExecutionStatus
    executed_refs: list[str]
    evidence: list[ExecutionEvidence]
    used_agent: bool
    fallback_reason: str | None = None
    tool_calls: list[dict[str, Any]] = Field(default_factory=list)
    simulated: bool = Field(description="True when no real target was contacted.")


class SecurityFindings(_Artifact):
    """Step 7: verified findings (CVSS computed by code), all endpoints merged."""

    findings: list[VerifiedFinding]
    analyzed_endpoints: list[str]
    failed_endpoints: list[str] = Field(default_factory=list)


class SecurityAssessmentReport(_Artifact):
    """Step 8: the final report (narrative by the agent, facts and rendering by code)."""

    report_title: str
    target_name: str
    markdown: str
    narrative: ReportNarrative
    metrics: ReportMetrics
    generated_at: datetime


class ScanPhase(StrEnum):
    CREATED = "created"
    PLANNING = "planning"
    AWAITING_APPROVAL = "awaiting_approval"
    REJECTED = "rejected"
    EXECUTING = "executing"
    COMPLETED = "completed"
    NOTHING_TO_EXECUTE = "nothing_to_execute"
    FAILED = "failed"


class StageRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    stage: str
    status: Literal["running", "completed", "failed"]
    attempts: int = 0
    started_at: datetime
    finished_at: datetime | None = None
    duration_s: float | None = None
    run_ids: list[str] = Field(default_factory=list)
    error_code: str | None = None
    error: str | None = None
    note: str | None = None


class ScanState(BaseModel):
    """CrewAI Flow state for one campaign. Artefacts are typed; nothing is free text."""

    id: str = ""  # CrewAI flow id (managed by CrewAI)
    scan_id: str = ""
    target_id: str = ""
    phase: ScanPhase = ScanPhase.CREATED
    spec_name: str = ""
    spec_sha256: str = ""
    inventory: APIInventory | None = None
    risk_assessment: SecurityRiskAssessment | None = None
    scenarios: TestScenarioCollection | None = None
    validated: ValidatedTestCollection | None = None
    policy_gate: PolicyGateResult | None = None
    approval_request: ApprovalRequest | None = None
    approval: ApprovalDecision | None = None
    execution: TestExecutionResults | None = None
    findings: SecurityFindings | None = None
    report: SecurityAssessmentReport | None = None
    stages: list[StageRecord] = Field(default_factory=list)
    error: str | None = None

    def stage(self, name: str) -> StageRecord | None:
        return next((s for s in reversed(self.stages) if s.stage == name), None)
