"""Typed, frozen model of the safe testing catalogue file."""

from __future__ import annotations

import re
from functools import cached_property

from pydantic import BaseModel, ConfigDict, Field, field_validator

from aisec_worker.contracts.common import (
    DetectorType,
    HttpMethod,
    OwaspApiCategory,
    category_by_code,
)


class _Frozen(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class CataloguePayload(_Frozen):
    id: str = Field(pattern=r"^[a-z0-9_]{1,40}$")
    value: str = Field(max_length=512)
    description: str = Field(max_length=200)


class CatalogueTechnique(_Frozen):
    id: str = Field(pattern=r"^api(10|[1-9])\.[a-z0-9_]{3,60}$")
    category: OwaspApiCategory
    name: str = Field(max_length=100)
    description: str = Field(max_length=300)
    methods: tuple[HttpMethod, ...] = Field(min_length=1)
    detectors: tuple[DetectorType, ...] = Field(min_length=1)
    requires_two_user_profiles: bool = False
    requires_placeholder: str | None = None
    required_auth_profile: str | None = None
    allows_new_body_fields: bool = False
    allows_headers: bool = False
    max_requests: int = Field(default=1, ge=1, le=20)
    destructive: bool = False
    enabled: bool = True
    payloads: tuple[CataloguePayload, ...] = ()

    @field_validator("category", mode="before")
    @classmethod
    def _category(cls, value: object) -> OwaspApiCategory:
        return value if isinstance(value, OwaspApiCategory) else category_by_code(str(value))

    def payload(self, payload_id: str) -> CataloguePayload | None:
        return next((p for p in self.payloads if p.id == payload_id), None)


class DeniedPattern(_Frozen):
    id: str = Field(pattern=r"^[A-Z0-9\-]{3,60}$")
    description: str = Field(max_length=200)
    pattern: str = Field(max_length=500)

    @field_validator("pattern")
    @classmethod
    def _compiles(cls, value: str) -> str:
        re.compile(value)
        return value

    @cached_property
    def regex(self) -> re.Pattern[str]:
        return re.compile(self.pattern)


class CatalogueRules(_Frozen):
    max_mutations: int = Field(ge=0, le=10)
    max_value_bytes: int = Field(ge=1, le=8192)
    max_sleep_seconds: int = Field(ge=0, le=30)
    allowed_placeholders: tuple[str, ...]
    forbidden_headers: tuple[str, ...]
    denied_patterns: tuple[DeniedPattern, ...]


class CatalogueMeta(_Frozen):
    id: str = Field(max_length=100)
    version: str = Field(max_length=40)
    maintained_by: str = Field(max_length=100)
    description: str = Field(default="", max_length=300)


class CatalogueDocument(_Frozen):
    catalogue: CatalogueMeta
    rules: CatalogueRules
    techniques: tuple[CatalogueTechnique, ...] = Field(min_length=1)

    @field_validator("techniques")
    @classmethod
    def _unique_ids(cls, value: tuple[CatalogueTechnique, ...]) -> tuple[CatalogueTechnique, ...]:
        ids = [t.id for t in value]
        if len(ids) != len(set(ids)):
            raise ValueError("technique ids must be unique")
        return value
