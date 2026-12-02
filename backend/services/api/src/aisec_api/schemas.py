"""Request and response models of the REST API (/api/v1)."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from aisec_api.db.models import ScanStatus
from aisec_worker.contracts.common import OwaspApiCategory

SLUG = r"^[a-z0-9][a-z0-9_\-]{1,63}$"


class _In(BaseModel):
    model_config = ConfigDict(extra="forbid")


class _Out(BaseModel):
    model_config = ConfigDict(from_attributes=True)


# -- targets -----------------------------------------------------------------------------------


class TargetAuthorizationIn(_In):
    valid_from: datetime
    valid_until: datetime
    allowed_categories: list[str] = Field(
        default_factory=lambda: [c.code for c in OwaspApiCategory], min_length=1, max_length=10
    )

    @model_validator(mode="after")
    def _window(self) -> TargetAuthorizationIn:
        if self.valid_until <= self.valid_from:
            raise ValueError("valid_until must be after valid_from")
        return self


class TargetCreate(_In):
    """A laboratory target. Validated by the deterministic RegisteredTarget rules."""

    target_id: str = Field(pattern=SLUG)
    name: str = Field(min_length=2, max_length=100)
    base_url: str = Field(max_length=300)
    allowed_hosts: list[str] = Field(min_length=1, max_length=10)
    allowed_ports: list[int] = Field(min_length=1, max_length=10)
    lab_networks: list[str] = Field(min_length=1, max_length=10)
    host_addresses: dict[str, list[str]] = Field(default_factory=dict)
    path_prefixes: list[str] = Field(default_factory=lambda: ["/"], max_length=20)
    excluded_paths: list[str] = Field(default_factory=list, max_length=50)
    allowed_methods: list[str] = Field(
        default_factory=lambda: ["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH"], max_length=7
    )
    authorization: TargetAuthorizationIn


class SpecificationSummary(_Out):
    id: int
    name: str
    title: str
    sha256: str
    operation_count: int
    imported_at: datetime


class TargetOut(_Out):
    target_id: str
    name: str
    environment: str
    base_url: str
    source: str
    execution_mode: str
    active: bool
    authorization_id: str
    authorized_by: str
    authorized_from: datetime
    authorized_until: datetime
    allowed_categories: list[str]
    path_prefixes: list[str]
    excluded_paths: list[str]
    allowed_methods: list[str]
    created_by: str
    created_at: datetime
    specifications: list[SpecificationSummary] = Field(default_factory=list)


# -- specifications ----------------------------------------------------------------------------


class SpecificationImport(_In):
    target_id: str = Field(pattern=SLUG)
    name: str = Field(min_length=1, max_length=200, pattern=r"^[A-Za-z0-9._\-]+$")
    content: str = Field(min_length=10, description="OpenAPI 3.x document (YAML or JSON). No URLs.")


class EndpointOut(_Out):
    ref: str
    method: str
    path: str
    operation_id: str | None
    summary: str | None
    auth_required: bool


class SpecificationOut(_Out):
    id: int
    target_id: str
    name: str
    title: str
    api_version: str
    openapi_version: str
    sha256: str
    size_bytes: int
    operation_count: int
    warnings: list[str]
    imported_by: str
    imported_at: datetime
    created: bool = True
    endpoints: list[EndpointOut]


# -- scans -------------------------------------------------------------------------------------


class ScanOptions(_In):
    campaign_max_endpoints: int = Field(default=3, ge=1, le=10)
    campaign_tests_per_endpoint: int = Field(default=2, ge=1, le=5)


class ScanCreate(_In):
    target_id: str = Field(pattern=SLUG)
    specification_id: int = Field(ge=1)
    options: ScanOptions = Field(default_factory=ScanOptions)


class ApprovalIn(_In):
    decision: Literal["approved", "rejected"]
    plan_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    comment: str = Field(default="", max_length=500)


class StageOut(BaseModel):
    stage: str
    status: str
    attempts: int = 0
    started_at: datetime | None = None
    finished_at: datetime | None = None
    duration_s: float | None = None
    error_code: str | None = None
    note: str | None = None


class ApprovalRequestOut(BaseModel):
    plan_sha256: str
    test_refs: list[str]
    counts_by_priority: dict[str, int]
    categories: list[str]
    endpoints: list[str]
    requested_at: datetime
    expires_at: datetime


class ApprovalDecisionOut(BaseModel):
    decision: str
    approver: str
    decided_at: datetime
    comment: str = ""


class ScanOut(BaseModel):
    scan_id: str
    status: ScanStatus
    phase: str
    target_id: str
    specification_id: int
    execution_mode: str
    options: dict[str, Any]
    created_by: str
    created_at: datetime
    updated_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    cancel_requested: bool
    error_code: str | None
    error_message: str | None
    approval_request: ApprovalRequestOut | None
    approval_decision: ApprovalDecisionOut | None
    stages: list[StageOut]
    counts: dict[str, int]


class ScanList(BaseModel):
    items: list[ScanOut]
    total: int
    limit: int
    offset: int


class AgentExecutionOut(_Out):
    id: int
    stage: str | None
    unit: str | None
    agent_key: str
    agent_title: str
    status: str
    started_at: datetime
    finished_at: datetime | None
    duration_s: float | None
    run_id: str | None
    models: list[str]
    metrics: dict[str, Any]
    input_sha256: str
    input_bytes: int
    error_code: str | None
    error_message: str | None
    output: dict[str, Any] | None = None


class EvidenceOut(_Out):
    ref: str
    kind: str
    test_ref: str | None
    endpoint_ref: str | None
    status_code: int | None
    latency_ms: int | None
    response_excerpt: str
    response_headers: dict[str, Any]
    signals: list[dict[str, Any]]


class VulnerabilityOut(_Out):
    ref: str
    endpoint_ref: str
    method: str
    path: str
    category: str
    title: str
    classification: str
    severity: str
    cvss_vector: str | None
    cvss_score: float | None
    strongest_signal: str
    test_refs: list[str]
    evidence_refs: list[str]
    reasoning: str
    remediation: str
    evidence: list[EvidenceOut] = Field(default_factory=list)


class FindingsOut(BaseModel):
    scan_id: str
    status: ScanStatus
    findings: list[VulnerabilityOut]
    test_results: int
    scenarios: int


class ComparisonOut(_Out):
    ai_findings: int
    zap_alerts: int
    matched: list[dict[str, Any]]
    ai_only: list[dict[str, Any]]
    zap_only: list[dict[str, Any]]
    summary: dict[str, Any]
    computed_at: datetime


class ReportOut(BaseModel):
    scan_id: str
    title: str
    target_name: str
    generated_at: datetime
    metrics: dict[str, Any]
    narrative: dict[str, Any]
    markdown: str
    comparison: ComparisonOut | None


class AuditLogOut(_Out):
    id: int
    created_at: datetime
    actor: str
    actor_role: str | None
    action: str
    resource_type: str | None
    resource_id: str | None
    outcome: str
    details: dict[str, Any]
    request_id: str | None
    hash: str


class ErrorOut(BaseModel):
    error: str
    message: str
    request_id: str | None = None
