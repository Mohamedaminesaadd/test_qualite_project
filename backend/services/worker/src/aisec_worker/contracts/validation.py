"""Payload Validator contracts.

Two layers decide a test's fate:

1. ``CatalogueDecision``: deterministic check against the independently
   maintained safe testing catalogue. This is the authority. A rejected test
   never reaches the agent.
2. ``ValidationVerdict``: the Payload Validator agent's semantic review of
   catalogue-allowed tests. It can only reject or escalate, never re-admit.

``FinalValidation`` is computed by code: approved only if both layers approve.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from aisec_worker.contracts.common import Ref, StrictModel, Text
from aisec_worker.contracts.recon import InventoryEndpoint
from aisec_worker.contracts.test_plan import TechniqueView, TestCaseSpec

ValidationReason = Literal[
    "approved_safe",
    "irrelevant_to_risk",
    "duplicate",
    "detector_cannot_observe",
    "may_corrupt_shared_state",
    "excessive_scope",
    "unclear_expected_behavior",
    "policy_concern",
    "other",
]


class CatalogueDecision(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    test_ref: str
    allowed: bool
    rule_ids: list[str] = Field(default_factory=list)
    reasons: list[str] = Field(default_factory=list)


class PayloadValidationInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    test_cases: list[TestCaseSpec] = Field(min_length=1, max_length=30)
    endpoints: list[InventoryEndpoint] = Field(min_length=1)
    techniques: list[TechniqueView] = Field(min_length=1)
    auth_profiles: list[str] = Field(min_length=1, description="Profile names only.")
    catalogue_label: str = Field(default="safe testing catalogue", max_length=120)


class ValidationVerdict(StrictModel):
    test_ref: Ref
    verdict: Literal["approve", "reject", "needs_human_review"]
    reasons: list[ValidationReason] = Field(min_length=1, max_length=4)
    note: Text


class ValidationReport(StrictModel):
    verdicts: list[ValidationVerdict] = Field(max_length=30)


class FinalValidation(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    test_ref: str
    status: Literal["approved", "rejected", "needs_human_review"]
    decided_by: Literal["catalogue", "validator_agent"]
    catalogue: CatalogueDecision
    agent_verdict: ValidationVerdict | None
    catalogue_id: str
    catalogue_version: str
    catalogue_sha256: str
    content_sha256: str = Field(description="Hash of the exact test case that was decided.")


class ValidationOutcome(BaseModel):
    decisions: list[FinalValidation]

    @property
    def approved_refs(self) -> list[str]:
        return [d.test_ref for d in self.decisions if d.status == "approved"]
