"""Deterministic security policy: may this test run against this target, now?

Checks, in order: the target identifier is the authorized lab target; the
authorization is approved and inside its validity window; the test category is
valid and covered by the authorization; the endpoint is in the scan's inventory;
the full safe-testing-catalogue check passes; and the ``PayloadPolicy`` accepts
the test's payloads (catalogue templates, placeholders or plain identifiers only;
no destructive, extraction, persistence or command-execution content). Every
violation carries a rule id so decisions are explainable and auditable, and every
payload rejection is logged. The same PayloadPolicy runs again in the controlled
executor before each request.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from datetime import UTC, datetime

from pydantic import BaseModel, ConfigDict, Field

from aisec_worker.catalogue import SafeTestingCatalogue
from aisec_worker.contracts.recon import InventoryEndpoint
from aisec_worker.contracts.scope import LabScope, TargetAuthorization
from aisec_worker.contracts.test_plan import TestCaseSpec
from aisec_worker.enforcement.payload_policy import PayloadPolicy
from aisec_worker.policy.authorization import AuthorizationSource

# Structural payload findings the catalogue check already reports under its own rule ids.
_DUPLICATES_OF_CATALOGUE = {
    "PAY-TECH-UNKNOWN",
    "PAY-TECH-DISABLED",
    "PAY-TECH-DESTRUCTIVE",
    "PAY-CATEGORY-MISMATCH",
    "PAY-MUTATION-SHAPE",
    "PAY-REF-UNKNOWN",
}


class PolicyViolation(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    rule_id: str
    message: str = Field(max_length=300)


class PolicyDecision(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    allowed: bool
    test_ref: str
    target_id: str
    endpoint_ref: str
    technique_id: str
    violations: list[PolicyViolation]
    authorization_id: str
    authorization_valid_until: datetime | None
    catalogue_version: str
    checked_at: datetime


class SecurityPolicy:
    def __init__(
        self,
        scope: LabScope,
        *,
        catalogue: SafeTestingCatalogue,
        inventory: Sequence[InventoryEndpoint],
        authorizations: AuthorizationSource,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
        payload_policy: PayloadPolicy | None = None,
    ) -> None:
        self.scope = scope
        self.catalogue = catalogue
        self.payload_policy = payload_policy or PayloadPolicy(catalogue)
        self.inventory = {e.ref: e for e in inventory}
        self.authorizations = authorizations
        self.clock = clock

    def current_authorization(self) -> tuple[TargetAuthorization | None, str | None]:
        """(authorization, reason-if-inactive) as of now."""
        auth = self.authorizations.current(self.scope.authorization.authorization_id)
        if auth is None:
            return None, f"authorization {self.scope.authorization.authorization_id} not found"
        if auth.target_id != self.scope.target.target_id:
            return auth, "authorization belongs to a different target"
        return auth, auth.inactive_reason(self.clock())

    def check(self, *, target_id: str, test: TestCaseSpec) -> PolicyDecision:
        violations: list[PolicyViolation] = []

        def deny(rule: str, message: str) -> None:
            violations.append(PolicyViolation(rule_id=rule, message=message))

        if target_id != self.scope.target.target_id:
            deny(
                "POLICY-TARGET-NOT-AUTHORIZED",
                f"target {target_id!r} is not the authorized lab target",
            )
        if self.scope.target.environment != "lab":  # unrepresentable today; kept as a tripwire
            deny("POLICY-NOT-LAB", "only isolated laboratory targets may be tested")

        auth, inactive = self.current_authorization()
        if inactive:
            deny("POLICY-AUTHORIZATION-INACTIVE", inactive)
        elif auth is not None and test.category not in auth.allowed_categories:
            deny(
                "POLICY-CATEGORY-NOT-AUTHORIZED",
                f"category {test.category.code} is not covered by the authorization",
            )

        endpoint = self.inventory.get(test.endpoint_ref)
        if endpoint is None:
            deny(
                "POLICY-ENDPOINT-OUT-OF-SCOPE",
                f"endpoint {test.endpoint_ref} is not in the scan inventory",
            )

        for rule_id, reason in self.catalogue.violations(test, endpoint, self.scope.auth_profiles):
            if rule_id != "CAT-ENDPOINT-UNKNOWN":  # already reported as out of scope
                deny(rule_id, reason)

        payload = self.payload_policy.screen(
            test, scan_id=self.scope.scan_id, target_id=self.scope.target.target_id
        )
        for rule_id, reason in payload.violations:
            if rule_id not in _DUPLICATES_OF_CATALOGUE:
                deny(rule_id, reason)

        return PolicyDecision(
            allowed=not violations,
            test_ref=test.ref,
            target_id=target_id,
            endpoint_ref=test.endpoint_ref,
            technique_id=test.technique_id,
            violations=violations,
            authorization_id=self.scope.authorization.authorization_id,
            authorization_valid_until=auth.valid_until if auth else None,
            catalogue_version=self.catalogue.version,
            checked_at=self.clock(),
        )
