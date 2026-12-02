"""Enforcement violations. Every refusal carries a stable rule id for audit and tests."""

from __future__ import annotations

from aisec_worker.errors import AISecError


class EnforcementViolation(AISecError):
    code = "enforcement_violation"
    default_hint = "Refused by deterministic security enforcement; nothing was sent."

    def __init__(self, rule: str, message: str) -> None:
        super().__init__(f"[{rule}] {message}")
        self.rule = rule


class ScopeViolation(EnforcementViolation):
    code = "scope_violation"


class RequestViolation(EnforcementViolation):
    code = "request_violation"


class PayloadViolation(EnforcementViolation):
    code = "payload_violation"


class RateLimitExceeded(EnforcementViolation):
    code = "rate_limited"


class CampaignNotApproved(EnforcementViolation):
    code = "campaign_not_approved"


class LabExecutionDisabled(EnforcementViolation):
    code = "lab_execution_disabled"
    default_hint = (
        "Run `aisec-worker security selftest` (all security tests must pass) and set "
        "LAB_EXECUTION_ENABLED=true."
    )


class CredentialPolicyError(EnforcementViolation):
    code = "credential_policy"
