"""Deterministic security enforcement and controlled execution.

Ordinary Python: no LLM, no agent and no workflow code is imported here (a test
enforces it), and no agent can reach these objects. See docs/SECURITY.md.
"""

from aisec_worker.enforcement.approval import AGENT_IDENTITIES, CampaignAuthorization
from aisec_worker.enforcement.attestation import LabExecutionGate, enforcement_fingerprint
from aisec_worker.enforcement.audit import AuditLogger, verify
from aisec_worker.enforcement.credentials import CredentialVault, SyntheticAccount
from aisec_worker.enforcement.errors import (
    CampaignNotApproved,
    CredentialPolicyError,
    EnforcementViolation,
    LabExecutionDisabled,
    PayloadViolation,
    RateLimitExceeded,
    RequestViolation,
    ScopeViolation,
)
from aisec_worker.enforcement.executor import ControlledHttpExecutor, ExecutionRecord
from aisec_worker.enforcement.payload_policy import PayloadPolicy, PlaceholderValues
from aisec_worker.enforcement.rate_limit import RateLimiter
from aisec_worker.enforcement.request_policy import ApiSurface, PlannedRequest, RequestPolicy
from aisec_worker.enforcement.scope import (
    RegistryResolver,
    ScopeValidator,
    StaticResolver,
    SystemResolver,
)
from aisec_worker.enforcement.targets import RegisteredTarget, TargetRegistry, load_targets

__all__ = [
    "AGENT_IDENTITIES",
    "ApiSurface",
    "AuditLogger",
    "CampaignAuthorization",
    "CampaignNotApproved",
    "ControlledHttpExecutor",
    "CredentialPolicyError",
    "CredentialVault",
    "EnforcementViolation",
    "ExecutionRecord",
    "LabExecutionDisabled",
    "LabExecutionGate",
    "PayloadPolicy",
    "PayloadViolation",
    "PlaceholderValues",
    "PlannedRequest",
    "RateLimitExceeded",
    "RateLimiter",
    "RegisteredTarget",
    "RegistryResolver",
    "RequestPolicy",
    "RequestViolation",
    "ScopeValidator",
    "ScopeViolation",
    "StaticResolver",
    "SyntheticAccount",
    "SystemResolver",
    "TargetRegistry",
    "enforcement_fingerprint",
    "load_targets",
    "verify",
]
