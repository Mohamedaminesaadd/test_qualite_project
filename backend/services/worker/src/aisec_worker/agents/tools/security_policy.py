"""SecurityPolicyTool: would this test case be allowed, here and now?

Validates a proposed test against the deterministic ``SecurityPolicy``:

* the target identifier is the authorized lab target of this scan;
* the authorization is approved and inside its validity window (re-read on
  every call, so a revocation takes effect immediately);
* the category is a valid OWASP API Top 10 (2023) category covered by the
  authorization;
* the endpoint identifier is in this scan's inventory;
* the safe testing catalogue allows the technique, method, parameters,
  payloads and placeholders.

The tool only *evaluates*; it changes nothing. Its answer cannot approve a test
either: approval happens in ``validate_test_plan``, which runs the same
deterministic checks itself.
"""

from __future__ import annotations

from typing import ClassVar, Literal

from pydantic import BaseModel, Field, field_validator

from aisec_worker.agents.tools.common import ContextTool, ToolArgs
from aisec_worker.contracts.common import DetectorType, category_by_code
from aisec_worker.contracts.scope import TARGET_ID_PATTERN
from aisec_worker.contracts.test_plan import Mutation, TestCaseSpec
from aisec_worker.policy.security_policy import PolicyDecision, PolicyViolation, SecurityPolicy


class PolicyMutation(ToolArgs):
    location: Literal["path", "query", "header", "body"]
    name: str = Field(min_length=1, max_length=100)
    value: str | None = Field(default=None, max_length=1000)
    payload_ref: str | None = Field(default=None, pattern=r"^[a-z0-9_]{1,40}$")


class SecurityPolicyInput(ToolArgs):
    target_id: str = Field(pattern=TARGET_ID_PATTERN, description="Target identifier of the test.")
    endpoint_ref: str = Field(pattern=r"^E\d{2,4}$")
    category: str = Field(max_length=60, description="OWASP API 2023 category, e.g. 'API1'.")
    technique_id: str = Field(pattern=r"^api(10|[1-9])\.[a-z0-9_]{3,60}$")
    auth_profile: str = Field(pattern=r"^[a-z0-9_]{1,40}$")
    mutations: list[PolicyMutation] = Field(default_factory=list, max_length=10)
    detectors: list[DetectorType] = Field(default_factory=list, max_length=6)
    test_ref: str = Field(default="TC00", pattern=r"^TC\d{2,4}$")

    @field_validator("category")
    @classmethod
    def _known_category(cls, value: str) -> str:
        return category_by_code(value).value


class SecurityPolicyTool(ContextTool):
    name: str = "security_policy"
    description: str = (
        "Check whether a proposed test is allowed: target identifier, authorization status, "
        "category, endpoint identifier and the safe testing catalogue rules. Returns allowed "
        "true/false with rule ids and reasons for every violation. Changes nothing."
    )
    args_schema: type[BaseModel] = SecurityPolicyInput
    output_model: ClassVar[type[BaseModel]] = PolicyDecision

    def execute(self, args: SecurityPolicyInput) -> PolicyDecision:
        ctx = self.context
        policy = SecurityPolicy(
            ctx.scope,
            catalogue=ctx.require_catalogue(),
            inventory=ctx.inventory,
            authorizations=ctx.authorizations,
            clock=ctx.clock,
        )
        technique = ctx.require_catalogue().technique(args.technique_id)
        detectors = args.detectors or (
            list(technique.detectors[:1]) if technique else ["status_differential"]
        )
        test = TestCaseSpec(
            ref=args.test_ref,
            endpoint_ref=args.endpoint_ref,
            category=category_by_code(args.category),
            technique_id=args.technique_id,
            auth_profile=args.auth_profile,
            mutations=[
                Mutation(location=m.location, name=m.name, value=m.value, payload_ref=m.payload_ref)
                for m in args.mutations[:5]
            ],
            expected_secure_behavior="(policy check)",
            detectors=detectors[:4],
            priority="P3",
            rationale="(policy check)",
        )
        decision = policy.check(target_id=args.target_id, test=test)
        if len(args.mutations) > 5:  # the catalogue never allows more than 5
            decision = decision.model_copy(
                update={
                    "allowed": False,
                    "violations": [
                        *decision.violations,
                        PolicyViolation(
                            rule_id="CAT-MUTATION-COUNT", message="at most 5 mutations are allowed"
                        ),
                    ],
                }
            )
        return decision
