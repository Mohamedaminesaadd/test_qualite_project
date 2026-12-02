"""Database models. Nothing secret is stored in plaintext:

* API tokens are stored as SHA-256 digests (tokens are 256-bit random values);
* target records never carry credentials (synthetic accounts live in the encrypted vault);
* imported specifications, evidence, agent outputs and audit details are redacted
  (tokens, passwords, keys, hashes) before they are written.
"""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from aisec_api.db.base import Base, enum_column, utcnow


class ScanStatus(StrEnum):
    PENDING = "PENDING"
    RUNNING = "RUNNING"
    WAITING_FOR_APPROVAL = "WAITING_FOR_APPROVAL"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"


TERMINAL_STATUSES = frozenset({ScanStatus.COMPLETED, ScanStatus.FAILED, ScanStatus.CANCELLED})


class Role(StrEnum):
    VIEWER = "viewer"
    ANALYST = "analyst"
    APPROVER = "approver"
    ADMIN = "admin"


class JobKind(StrEnum):
    PLAN = "plan"
    EXECUTE = "execute"


class JobStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    DONE = "done"
    FAILED = "failed"
    CANCELLED = "cancelled"


class AgentRunStatus(StrEnum):
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELLED = "cancelled"


# -- identity ----------------------------------------------------------------------------------


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True)
    role: Mapped[Role] = mapped_column(enum_column(Role, "user_role"))
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)

    tokens: Mapped[list[ApiToken]] = relationship(back_populates="user")


class ApiToken(Base):
    __tablename__ = "api_tokens"

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(100))
    token_prefix: Mapped[str] = mapped_column(String(16), doc="First characters, to identify it.")
    token_sha256: Mapped[str] = mapped_column(String(64), unique=True, doc="Never the token.")
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    expires_at: Mapped[datetime | None]
    revoked_at: Mapped[datetime | None]
    last_used_at: Mapped[datetime | None]

    user: Mapped[User] = relationship(back_populates="tokens")


# -- targets and specifications ---------------------------------------------------------------


class Target(Base):
    __tablename__ = "targets"
    __table_args__ = (CheckConstraint("environment = 'lab'", name="lab_only"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    target_id: Mapped[str] = mapped_column(String(64), unique=True)
    name: Mapped[str] = mapped_column(String(100))
    environment: Mapped[str] = mapped_column(String(16), default="lab")
    base_url: Mapped[str] = mapped_column(String(300))
    registration: Mapped[dict[str, Any]] = mapped_column(doc="Validated RegisteredTarget fields.")
    source: Mapped[str] = mapped_column(String(16), doc="'registry' (reviewed file) or 'api'.")
    execution_mode: Mapped[str] = mapped_column(String(16), doc="'simulated' or 'lab'.")
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    authorization_id: Mapped[str] = mapped_column(String(64))
    authorized_by: Mapped[str] = mapped_column(String(100))
    authorized_from: Mapped[datetime]
    authorized_until: Mapped[datetime]
    allowed_categories: Mapped[list[Any]]
    created_by: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(default=utcnow)

    specifications: Mapped[list[ApiSpecification]] = relationship(back_populates="target")


class ApiSpecification(Base):
    __tablename__ = "api_specifications"
    __table_args__ = (UniqueConstraint("target_pk", "sha256"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    target_pk: Mapped[int] = mapped_column(
        ForeignKey("targets.id", ondelete="RESTRICT"), index=True
    )
    name: Mapped[str] = mapped_column(String(200))
    title: Mapped[str] = mapped_column(String(200))
    api_version: Mapped[str] = mapped_column(String(50))
    openapi_version: Mapped[str] = mapped_column(String(20))
    sha256: Mapped[str] = mapped_column(String(64))
    size_bytes: Mapped[int] = mapped_column(Integer)
    content: Mapped[str] = mapped_column(Text, doc="Redacted copy of the imported document.")
    operation_count: Mapped[int] = mapped_column(Integer)
    warnings: Mapped[list[Any]]
    imported_by: Mapped[str] = mapped_column(String(64))
    imported_at: Mapped[datetime] = mapped_column(default=utcnow)

    target: Mapped[Target] = relationship(back_populates="specifications")
    endpoints: Mapped[list[ApiEndpoint]] = relationship(
        back_populates="specification", order_by="ApiEndpoint.id", cascade="all, delete-orphan"
    )


class ApiEndpoint(Base):
    __tablename__ = "api_endpoints"
    __table_args__ = (UniqueConstraint("specification_id", "ref"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    specification_id: Mapped[int] = mapped_column(
        ForeignKey("api_specifications.id", ondelete="CASCADE"), index=True
    )
    ref: Mapped[str] = mapped_column(String(8))
    method: Mapped[str] = mapped_column(String(10))
    path: Mapped[str] = mapped_column(String(300))
    operation_id: Mapped[str | None] = mapped_column(String(100))
    summary: Mapped[str | None] = mapped_column(String(300))
    tags: Mapped[list[Any]]
    auth_required: Mapped[bool] = mapped_column(Boolean)
    parameters: Mapped[list[Any]]
    request_fields: Mapped[list[Any]]

    specification: Mapped[ApiSpecification] = relationship(back_populates="endpoints")


# -- scans and execution tracking -------------------------------------------------------------


class SecurityScan(Base):
    __tablename__ = "security_scans"
    __table_args__ = (Index("ix_security_scans_status_created", "status", "created_at"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[str] = mapped_column(String(64), unique=True)
    target_pk: Mapped[int] = mapped_column(
        ForeignKey("targets.id", ondelete="RESTRICT"), index=True
    )
    specification_id: Mapped[int] = mapped_column(
        ForeignKey("api_specifications.id", ondelete="RESTRICT"), index=True
    )
    status: Mapped[ScanStatus] = mapped_column(enum_column(ScanStatus, "scan_status"))
    phase: Mapped[str] = mapped_column(String(32), default="created", doc="Workflow phase.")
    execution_mode: Mapped[str] = mapped_column(String(16))
    options: Mapped[dict[str, Any]]
    created_by: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(default=utcnow, onupdate=utcnow)
    started_at: Mapped[datetime | None]
    finished_at: Mapped[datetime | None]
    cancel_requested: Mapped[bool] = mapped_column(Boolean, default=False)
    error_code: Mapped[str | None] = mapped_column(String(64))
    error_message: Mapped[str | None] = mapped_column(Text)
    plan_sha256: Mapped[str | None] = mapped_column(String(64))
    approval_request: Mapped[dict[str, Any] | None]
    approval_decision: Mapped[dict[str, Any] | None]
    approved_by: Mapped[str | None] = mapped_column(String(64))
    decided_at: Mapped[datetime | None]
    state: Mapped[dict[str, Any] | None] = mapped_column(doc="Workflow ScanState (typed JSON).")

    target: Mapped[Target] = relationship()
    specification: Mapped[ApiSpecification] = relationship()


class ScanJob(Base):
    """Work queue for the scan worker (claimed with SELECT ... FOR UPDATE SKIP LOCKED)."""

    __tablename__ = "scan_jobs"
    __table_args__ = (Index("ix_scan_jobs_queue", "status", "available_at"),)

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    scan_pk: Mapped[int] = mapped_column(
        ForeignKey("security_scans.id", ondelete="CASCADE"), index=True
    )
    kind: Mapped[JobKind] = mapped_column(enum_column(JobKind, "job_kind"))
    status: Mapped[JobStatus] = mapped_column(enum_column(JobStatus, "job_status"))
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    available_at: Mapped[datetime] = mapped_column(default=utcnow)
    claimed_by: Mapped[str | None] = mapped_column(String(100))
    claimed_at: Mapped[datetime | None]
    heartbeat_at: Mapped[datetime | None]
    finished_at: Mapped[datetime | None]
    error: Mapped[str | None] = mapped_column(Text)


class AgentExecution(Base):
    __tablename__ = "agent_executions"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    scan_pk: Mapped[int] = mapped_column(
        ForeignKey("security_scans.id", ondelete="CASCADE"), index=True
    )
    run_id: Mapped[str | None] = mapped_column(String(32))
    stage: Mapped[str | None] = mapped_column(String(40))
    unit: Mapped[str | None] = mapped_column(String(40))
    agent_key: Mapped[str] = mapped_column(String(40))
    agent_title: Mapped[str] = mapped_column(String(100))
    status: Mapped[AgentRunStatus] = mapped_column(enum_column(AgentRunStatus, "agent_run_status"))
    started_at: Mapped[datetime] = mapped_column(default=utcnow)
    finished_at: Mapped[datetime | None]
    duration_s: Mapped[float | None] = mapped_column(Float)
    models: Mapped[list[Any]]
    metrics: Mapped[dict[str, Any]]
    input_sha256: Mapped[str] = mapped_column(String(64))
    input_bytes: Mapped[int] = mapped_column(Integer)
    output: Mapped[dict[str, Any] | None] = mapped_column(doc="Validated agent output (redacted).")
    error_code: Mapped[str | None] = mapped_column(String(64))
    error_message: Mapped[str | None] = mapped_column(Text)


class TestScenario(Base):
    __test__ = False  # not a pytest class
    __tablename__ = "test_scenarios"
    __table_args__ = (UniqueConstraint("scan_pk", "ref"),)

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    scan_pk: Mapped[int] = mapped_column(
        ForeignKey("security_scans.id", ondelete="CASCADE"), index=True
    )
    ref: Mapped[str] = mapped_column(String(8))
    endpoint_ref: Mapped[str] = mapped_column(String(8))
    category: Mapped[str] = mapped_column(String(80))
    technique_id: Mapped[str] = mapped_column(String(80))
    auth_profile: Mapped[str] = mapped_column(String(40))
    priority: Mapped[str] = mapped_column(String(4))
    mutations: Mapped[list[Any]]
    detectors: Mapped[list[Any]]
    expected_secure_behavior: Mapped[str] = mapped_column(Text)
    rationale: Mapped[str] = mapped_column(Text)
    content_sha256: Mapped[str] = mapped_column(String(64))
    validation_status: Mapped[str] = mapped_column(String(24))
    rule_ids: Mapped[list[Any]]
    executable: Mapped[bool] = mapped_column(Boolean, default=False)


class SecurityTestResult(Base):
    __test__ = False
    __tablename__ = "security_test_results"
    __table_args__ = (UniqueConstraint("scan_pk", "test_ref"),)

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    scan_pk: Mapped[int] = mapped_column(
        ForeignKey("security_scans.id", ondelete="CASCADE"), index=True
    )
    scenario_id: Mapped[int | None] = mapped_column(
        ForeignKey("test_scenarios.id", ondelete="SET NULL")
    )
    test_ref: Mapped[str] = mapped_column(String(8))
    endpoint_ref: Mapped[str | None] = mapped_column(String(8))
    status_code: Mapped[int | None] = mapped_column(Integer)
    latency_ms: Mapped[int | None] = mapped_column(Integer)
    signals: Mapped[list[Any]]
    evidence_ref: Mapped[str | None] = mapped_column(String(8))
    simulated: Mapped[bool] = mapped_column(Boolean)


class Evidence(Base):
    __tablename__ = "evidence"
    __table_args__ = (UniqueConstraint("scan_pk", "ref"),)

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    scan_pk: Mapped[int] = mapped_column(
        ForeignKey("security_scans.id", ondelete="CASCADE"), index=True
    )
    ref: Mapped[str] = mapped_column(String(8))
    kind: Mapped[str] = mapped_column(String(16))
    test_ref: Mapped[str | None] = mapped_column(String(8))
    endpoint_ref: Mapped[str | None] = mapped_column(String(8))
    status_code: Mapped[int | None] = mapped_column(Integer)
    latency_ms: Mapped[int | None] = mapped_column(Integer)
    response_excerpt: Mapped[str] = mapped_column(Text, doc="Redacted, truncated target content.")
    response_headers: Mapped[dict[str, Any]]
    signals: Mapped[list[Any]]


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"
    __table_args__ = (UniqueConstraint("scan_pk", "ref"),)

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    scan_pk: Mapped[int] = mapped_column(
        ForeignKey("security_scans.id", ondelete="CASCADE"), index=True
    )
    ref: Mapped[str] = mapped_column(String(8))
    endpoint_ref: Mapped[str] = mapped_column(String(8))
    method: Mapped[str] = mapped_column(String(10))
    path: Mapped[str] = mapped_column(String(300))
    category: Mapped[str] = mapped_column(String(80))
    title: Mapped[str] = mapped_column(String(200))
    classification: Mapped[str] = mapped_column(String(24))
    severity: Mapped[str] = mapped_column(String(16))
    cvss_vector: Mapped[str | None] = mapped_column(String(100))
    cvss_score: Mapped[float | None] = mapped_column(Float)
    strongest_signal: Mapped[str] = mapped_column(String(8))
    test_refs: Mapped[list[Any]]
    evidence_refs: Mapped[list[Any]]
    reasoning: Mapped[str] = mapped_column(Text)
    remediation: Mapped[str] = mapped_column(Text)


class ZapScanRun(Base):
    __tablename__ = "zap_scan_runs"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    run_id: Mapped[str] = mapped_column(String(64), unique=True)
    target_pk: Mapped[int] = mapped_column(ForeignKey("targets.id", ondelete="CASCADE"), index=True)
    scan_pk: Mapped[int | None] = mapped_column(
        ForeignKey("security_scans.id", ondelete="SET NULL")
    )
    kind: Mapped[str] = mapped_column(String(16), default="passive")
    started_at: Mapped[datetime]
    finished_at: Mapped[datetime]
    requested: Mapped[int] = mapped_column(Integer)
    sent: Mapped[int] = mapped_column(Integer)
    refused: Mapped[int] = mapped_column(Integer)
    failed: Mapped[int] = mapped_column(Integer)
    report: Mapped[dict[str, Any]]

    alerts: Mapped[list[ZapAlert]] = relationship(
        back_populates="run", cascade="all, delete-orphan"
    )


class ZapAlert(Base):
    __tablename__ = "zap_alerts"
    __table_args__ = (UniqueConstraint("run_pk", "alert_ref"),)

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    run_pk: Mapped[int] = mapped_column(
        ForeignKey("zap_scan_runs.id", ondelete="CASCADE"), index=True
    )
    target_pk: Mapped[int] = mapped_column(ForeignKey("targets.id", ondelete="CASCADE"), index=True)
    alert_ref: Mapped[str] = mapped_column(String(8))
    plugin_id: Mapped[int] = mapped_column(Integer)
    name: Mapped[str] = mapped_column(String(150))
    risk: Mapped[str] = mapped_column(String(16))
    confidence: Mapped[str] = mapped_column(String(16))
    cwe_id: Mapped[int | None] = mapped_column(Integer)
    wasc_id: Mapped[int | None] = mapped_column(Integer)
    method: Mapped[str] = mapped_column(String(10))
    path: Mapped[str] = mapped_column(String(300))
    param: Mapped[str | None] = mapped_column(String(100))
    occurrences: Mapped[int] = mapped_column(Integer)
    attack_used: Mapped[bool] = mapped_column(Boolean)
    evidence_snippet: Mapped[str | None] = mapped_column(String(160))
    description: Mapped[str] = mapped_column(String(300))
    solution: Mapped[str] = mapped_column(String(300))
    observed_at: Mapped[datetime] = mapped_column(default=utcnow)

    run: Mapped[ZapScanRun] = relationship(back_populates="alerts")


class ComparisonResult(Base):
    """AI findings of a scan compared with ZAP alerts for the same target (evaluation)."""

    __tablename__ = "comparison_results"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    scan_pk: Mapped[int] = mapped_column(
        ForeignKey("security_scans.id", ondelete="CASCADE"), unique=True
    )
    ai_findings: Mapped[int] = mapped_column(Integer)
    zap_alerts: Mapped[int] = mapped_column(Integer)
    matched: Mapped[list[Any]]
    ai_only: Mapped[list[Any]]
    zap_only: Mapped[list[Any]]
    summary: Mapped[dict[str, Any]]
    computed_at: Mapped[datetime] = mapped_column(default=utcnow)


class SecurityReport(Base):
    __tablename__ = "security_reports"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    scan_pk: Mapped[int] = mapped_column(
        ForeignKey("security_scans.id", ondelete="CASCADE"), unique=True
    )
    title: Mapped[str] = mapped_column(String(200))
    target_name: Mapped[str] = mapped_column(String(200))
    markdown: Mapped[str] = mapped_column(Text)
    narrative: Mapped[dict[str, Any]]
    metrics: Mapped[dict[str, Any]]
    generated_at: Mapped[datetime]


# -- audit -------------------------------------------------------------------------------------


class AuditLog(Base):
    """Append-only, hash-chained audit trail (``prev_hash`` -> ``hash``)."""

    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    created_at: Mapped[datetime] = mapped_column(default=utcnow, index=True)
    actor: Mapped[str] = mapped_column(String(64))
    actor_role: Mapped[str | None] = mapped_column(String(16))
    action: Mapped[str] = mapped_column(String(64), index=True)
    resource_type: Mapped[str | None] = mapped_column(String(40))
    resource_id: Mapped[str | None] = mapped_column(String(100))
    outcome: Mapped[str] = mapped_column(String(16))
    details: Mapped[dict[str, Any]]
    client_ip: Mapped[str | None] = mapped_column(String(64))
    request_id: Mapped[str | None] = mapped_column(String(64))
    prev_hash: Mapped[str] = mapped_column(String(64))
    hash: Mapped[str] = mapped_column(String(64), unique=True)
