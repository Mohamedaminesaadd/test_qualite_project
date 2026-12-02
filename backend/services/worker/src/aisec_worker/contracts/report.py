"""Report Generator contracts.

Facts (counts, severities, scores, endpoints) come from ``ReportInput``, built
by code from verified findings. The agent writes only ``ReportNarrative``; a
deterministic renderer assembles both into the final report.
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from aisec_worker.contracts.common import LongText, Ref, StrictModel, Text
from aisec_worker.contracts.findings import FindingClassification


class ReportFinding(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    ref: str
    title: str
    category: str
    classification: FindingClassification
    severity: str
    cvss_score: float | None
    method: str
    path: str
    reasoning: str
    remediation: str


class ReportMetrics(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    total_findings: int
    reported_findings: int = Field(description="confirmed + potential")
    by_classification: dict[str, int]
    by_severity: dict[str, int]
    by_category: dict[str, int]


class ReportInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    report_title: str = Field(max_length=200)
    target_name: str = Field(max_length=200)
    scan_id: str = Field(max_length=64)
    generated_at: datetime
    findings: list[ReportFinding] = Field(max_length=50, description="Confirmed and potential.")
    metrics: ReportMetrics


class FindingNarrative(StrictModel):
    finding_ref: Ref
    narrative: LongText
    business_impact: Text
    remediation_steps: list[Text] = Field(min_length=1, max_length=6)


class RoadmapItem(StrictModel):
    horizon: Literal["immediate", "short_term", "medium_term"]
    action: Text
    finding_refs: list[Ref] = Field(min_length=1, max_length=10)


class ReportNarrative(StrictModel):
    executive_summary: LongText
    scope_and_methodology: Text
    finding_narratives: list[FindingNarrative] = Field(max_length=50)
    remediation_roadmap: list[RoadmapItem] = Field(max_length=8)
    conclusion: Text


class SecurityReport(BaseModel):
    input: ReportInput
    narrative: ReportNarrative
    markdown: str
