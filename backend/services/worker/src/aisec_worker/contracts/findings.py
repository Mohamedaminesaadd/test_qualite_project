"""Result Analyzer contracts."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from aisec_worker.contracts.common import (
    DetectorType,
    LongText,
    OwaspApiCategory,
    Ref,
    Severity,
    ShortText,
    StrictModel,
    Text,
)
from aisec_worker.contracts.recon import InventoryEndpoint
from aisec_worker.contracts.test_plan import TestCaseSpec

FindingClassification = Literal["confirmed", "potential", "false_positive", "inconclusive"]


class Signal(BaseModel):
    """Deterministic detector output attached to one execution."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    detector: DetectorType
    strength: Literal["weak", "medium", "strong"]
    detail: str = Field(max_length=300)


class ExecutionEvidence(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    ref: str = Field(pattern=r"^X\d{2,4}$")
    test_ref: str | None = Field(description="None for a baseline request.")
    endpoint_ref: str | None = Field(default=None, pattern=r"^E\d{2,4}$")
    kind: Literal["baseline", "test"]
    status_code: int | None = Field(default=None, ge=100, le=599)
    latency_ms: int | None = Field(default=None, ge=0)
    response_excerpt: str = Field(
        default="", max_length=4000, description="Redacted, truncated, UNTRUSTED target content."
    )
    response_headers: dict[str, str] = Field(
        default_factory=dict, max_length=40, description="Selected, redacted response headers."
    )
    signals: list[Signal] = Field(default_factory=list, max_length=10)


class ResultAnalysisInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    endpoint: InventoryEndpoint
    test_cases: list[TestCaseSpec] = Field(min_length=1, max_length=15)
    evidence: list[ExecutionEvidence] = Field(min_length=1, max_length=40)


class Finding(StrictModel):
    ref: Ref
    endpoint_ref: Ref
    test_refs: list[Ref] = Field(min_length=1, max_length=10)
    category: OwaspApiCategory
    title: ShortText
    classification: FindingClassification
    severity: Severity
    cvss_vector: ShortText | None
    evidence_refs: list[Ref] = Field(min_length=1, max_length=10)
    reasoning: LongText
    remediation: Text


class FindingsReport(StrictModel):
    findings: list[Finding] = Field(max_length=20)


class VerifiedFinding(BaseModel):
    """A finding after code-side verification (CVSS computed by code, provenance kept)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    finding: Finding
    method: str
    path: str
    cvss_score: float | None
    strongest_signal: Literal["none", "weak", "medium", "strong"]
