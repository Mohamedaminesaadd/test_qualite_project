"""Test Scenario Generator contracts."""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from aisec_worker.contracts.analysis import EndpointRisk
from aisec_worker.contracts.common import (
    DetectorType,
    OwaspApiCategory,
    Priority,
    Ref,
    ShortText,
    StrictModel,
    Text,
)
from aisec_worker.contracts.recon import InventoryEndpoint

# <= 1500: larger bounds break Ollama's grammar compiler (see contracts/common.py, rule 6).
MutationValue = Annotated[str, StringConstraints(max_length=1000)]


class TechniqueView(BaseModel):
    """Read-only projection of a catalogue technique, shown to the generator and validator."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str
    category: OwaspApiCategory
    name: str
    description: str
    methods: list[str]
    detectors: list[DetectorType]
    requires_two_user_profiles: bool
    allows_new_body_fields: bool
    allows_headers: bool
    payloads: dict[str, str] = Field(description="payload_ref -> value")


class TestDesignInput(BaseModel):
    __test__ = False  # not a pytest test class

    model_config = ConfigDict(extra="forbid")

    endpoints: list[InventoryEndpoint] = Field(min_length=1, max_length=10)
    risks: list[EndpointRisk] = Field(max_length=60)
    techniques: list[TechniqueView] = Field(min_length=1)
    auth_profiles: list[str] = Field(
        min_length=1, description="Profile NAMES only (e.g. anonymous, user_a). Never secrets."
    )
    max_tests_per_endpoint: int = Field(default=3, ge=1, le=10)


class Mutation(StrictModel):
    location: Literal["path", "query", "header", "body"]
    name: ShortText
    value: MutationValue | None
    payload_ref: ShortText | None


class TestCaseSpec(StrictModel):
    __test__ = False  # not a pytest test class

    ref: Ref
    endpoint_ref: Ref
    category: OwaspApiCategory
    technique_id: ShortText
    auth_profile: ShortText
    mutations: list[Mutation] = Field(max_length=5)
    expected_secure_behavior: Text
    detectors: list[DetectorType] = Field(min_length=1, max_length=4)
    priority: Priority
    rationale: Text


class TestPlan(StrictModel):
    __test__ = False  # not a pytest test class

    test_cases: list[TestCaseSpec] = Field(max_length=30)
