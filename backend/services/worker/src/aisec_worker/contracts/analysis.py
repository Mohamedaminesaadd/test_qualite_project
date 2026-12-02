"""Security Analyst contracts (OWASP API Security Top 10, 2023)."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

from aisec_worker.contracts.common import (
    Level,
    OwaspApiCategory,
    Priority,
    Ref,
    Severity,
    ShortText,
    StrictModel,
    Text,
)
from aisec_worker.contracts.recon import InventoryEndpoint


class SecurityAnalysisInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    endpoints: list[InventoryEndpoint] = Field(min_length=1, max_length=15)
    allowed_categories: list[OwaspApiCategory] = Field(
        default_factory=lambda: list(OwaspApiCategory), min_length=1
    )


class EndpointRisk(StrictModel):
    endpoint_ref: Ref
    category: OwaspApiCategory
    title: ShortText
    likelihood: Level
    impact: Severity
    priority: Priority
    rationale: Text
    evidence: Text


class RiskAssessment(StrictModel):
    risks: list[EndpointRisk] = Field(max_length=40)
    summary: Text
