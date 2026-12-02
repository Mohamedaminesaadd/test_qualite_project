"""The approved laboratory scope every tool operates in.

Built by code from the target registry and its authorization record (later from
PostgreSQL), never by an LLM. Hostnames are kept here for code-side checks (for
example, dropping ZAP alerts for other hosts) and are never returned to an agent.
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from aisec_worker.contracts.common import OwaspApiCategory, category_by_code

TARGET_ID_PATTERN = r"^[a-z0-9][a-z0-9_\-]{1,63}$"


class _Frozen(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class LabTarget(_Frozen):
    target_id: str = Field(pattern=TARGET_ID_PATTERN)
    name: str = Field(max_length=100)
    environment: Literal["lab"] = "lab"  # nothing else can be represented
    hosts: tuple[str, ...] = Field(
        default=(), max_length=10, description="Internal lab hostnames (code-only)."
    )

    @field_validator("hosts")
    @classmethod
    def _lowercase(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(h.strip().lower() for h in value if h.strip())


class TargetAuthorization(_Frozen):
    authorization_id: str = Field(pattern=r"^[A-Za-z0-9_\-]{1,64}$")
    target_id: str = Field(pattern=TARGET_ID_PATTERN)
    status: Literal["pending", "approved", "revoked", "expired"]
    valid_from: datetime
    valid_until: datetime
    allowed_categories: tuple[OwaspApiCategory, ...] = Field(min_length=1)
    approved_by: str = Field(max_length=100)

    @field_validator("allowed_categories", mode="before")
    @classmethod
    def _codes(cls, value: object) -> object:
        if isinstance(value, list | tuple):
            return tuple(
                c if isinstance(c, OwaspApiCategory) else category_by_code(str(c)) for c in value
            )
        return value

    @model_validator(mode="after")
    def _window(self) -> TargetAuthorization:
        if self.valid_until <= self.valid_from:
            raise ValueError("valid_until must be after valid_from")
        return self

    def inactive_reason(self, now: datetime) -> str | None:
        if self.status != "approved":
            return f"authorization {self.authorization_id} is {self.status}"
        if now < self.valid_from:
            return f"authorization {self.authorization_id} is not valid yet"
        if now >= self.valid_until:
            return (
                f"authorization {self.authorization_id} expired at {self.valid_until.isoformat()}"
            )
        return None


class LabScope(_Frozen):
    scan_id: str = Field(pattern=r"^[A-Za-z0-9_\-]{1,64}$")
    target: LabTarget
    authorization: TargetAuthorization
    auth_profiles: tuple[str, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def _same_target(self) -> LabScope:
        if self.authorization.target_id != self.target.target_id:
            raise ValueError("authorization belongs to a different target")
        return self
