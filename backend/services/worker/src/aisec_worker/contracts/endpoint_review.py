"""Contracts for the endpoint-review demo crew (API Analyst -> Security Analyst)."""

from __future__ import annotations

import json
import re
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from aisec_worker.contracts.common import (
    HttpMethod,
    Level,
    LongText,
    OwaspApiCategory,
    ParamLocation,
    PathTemplate,
    PathText,
    Severity,
    ShortText,
    StrictModel,
    Text,
)

_PATH_PARAM_RE = re.compile(r"{([^{}]+)}")

# --------------------------------------------------------------------------------------------
# Input (provided by code, never by an LLM; may contain target-derived data)
# --------------------------------------------------------------------------------------------


class EndpointParameter(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=100)
    location: ParamLocation
    type: str = Field(default="string", max_length=30)
    required: bool = False
    description: str | None = Field(default=None, max_length=300)


class EndpointAuthentication(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scheme: Literal["none", "bearer", "basic", "api_key", "cookie_session"]
    location: Literal["header", "query", "cookie"] | None = None
    name: str | None = Field(default=None, max_length=100)


class SampleResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: int = Field(ge=100, le=599)
    body: Any = None


class EndpointSpec(BaseModel):
    """An endpoint to review: what recon would hand to the analysis stage."""

    model_config = ConfigDict(extra="forbid")

    method: HttpMethod
    path: PathTemplate
    description: str | None = Field(default=None, max_length=500)
    authentication: EndpointAuthentication
    parameters: list[EndpointParameter] = Field(default_factory=list, max_length=40)
    sample_response: SampleResponse | None = None

    def path_parameters(self) -> set[str]:
        return set(_PATH_PARAM_RE.findall(self.path))

    def to_prompt_json(self, max_chars: int = 6000) -> str:
        """Compact JSON for prompts, truncated so target data cannot blow the context window."""
        text = self.model_dump_json(exclude_none=True)
        if len(text) <= max_chars:
            return text
        data = json.loads(text)
        data.pop("sample_response", None)
        data["sample_response_note"] = "omitted: too large"
        return json.dumps(data)[:max_chars]


# --------------------------------------------------------------------------------------------
# Agent 1 output: API Analyst
# --------------------------------------------------------------------------------------------


class ParameterAnalysis(StrictModel):
    name: ShortText
    location: ParamLocation
    data_type: Literal["string", "integer", "number", "boolean", "object", "array", "unknown"]
    semantic: Literal[
        "object_identifier",
        "user_identifier",
        "url",
        "file",
        "pagination",
        "role_or_privilege",
        "free_text",
        "credential",
        "other",
    ]
    user_controlled: bool
    note: Text


class SensitiveField(StrictModel):
    field: ShortText
    category: Literal[
        "credential",
        "personal_data",
        "security_token",
        "authorization",
        "internal_infrastructure",
        "other",
    ]
    reason: Text


class EndpointAnalysis(StrictModel):
    method: HttpMethod
    path: PathText
    purpose: Text
    authentication_required: bool
    authentication_scheme: Literal[
        "none", "bearer", "basic", "api_key", "cookie_session", "unknown"
    ]
    parameters: list[ParameterAnalysis] = Field(max_length=40)
    sensitive_response_fields: list[SensitiveField] = Field(max_length=30)
    observations: list[Text] = Field(min_length=1, max_length=10)


# --------------------------------------------------------------------------------------------
# Agent 2 output: Security Analyst
# --------------------------------------------------------------------------------------------


class RiskFinding(StrictModel):
    category: OwaspApiCategory
    title: ShortText
    description: LongText
    evidence: Text = Field(description="Which facts from the analysis support this risk.")
    likelihood: Level
    impact: Severity


class AnalysisReview(StrictModel):
    completeness_score: int = Field(ge=1, le=5, description="1 = major gaps, 5 = complete.")
    gaps: list[Text] = Field(max_length=6)


class SecurityEvaluation(StrictModel):
    method: HttpMethod
    path: PathText
    overall_risk: Severity
    risk_score: float = Field(ge=0.0, le=10.0)
    risks: list[RiskFinding] = Field(max_length=10)
    recommended_tests: list[Text] = Field(
        max_length=8, description="Test ideas for later validation; nothing is executed here."
    )
    remediations: list[Text] = Field(max_length=8)
    analysis_review: AnalysisReview


# --------------------------------------------------------------------------------------------
# Combined result returned by the crew wrapper
# --------------------------------------------------------------------------------------------


class EndpointReviewResult(BaseModel):
    endpoint: EndpointSpec
    analysis: EndpointAnalysis
    evaluation: SecurityEvaluation
    run: dict[str, Any] = Field(default_factory=dict, description="Run id, model, timings, tokens.")
