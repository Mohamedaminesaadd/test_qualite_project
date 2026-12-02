"""Reconnaissance contracts.

``OpenAPIDigest`` is produced by deterministic code (``aisec_worker.openapi``)
from an *untrusted* API description. ``APIInventory`` is the Recon agent's
output, cross-checked against the digest by its guardrail.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from aisec_worker.contracts.common import (
    DataType,
    HttpMethod,
    ParamLocation,
    ParamSemantic,
    PathTemplate,
    PathText,
    Ref,
    Sensitivity,
    ShortText,
    StrictModel,
    Text,
)

# --------------------------------------------------------------------------------------------
# Digest (code-produced; text fields already sanitised and truncated)
# --------------------------------------------------------------------------------------------


class _Digest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class DigestParameter(_Digest):
    name: str = Field(max_length=100)
    location: ParamLocation
    required: bool
    schema_type: DataType
    description: str | None = Field(default=None, max_length=200)


class DigestField(_Digest):
    name: str = Field(max_length=120, description="Dotted path, e.g. 'data.email'.")
    schema_type: DataType


class DigestOperation(_Digest):
    ref: str = Field(pattern=r"^E\d{2,4}$")
    method: HttpMethod
    path: PathTemplate
    operation_id: str | None = Field(default=None, max_length=100)
    summary: str | None = Field(default=None, max_length=300)
    tags: list[str] = Field(default_factory=list, max_length=5)
    parameters: list[DigestParameter] = Field(default_factory=list, max_length=40)
    request_content_types: list[str] = Field(default_factory=list, max_length=5)
    request_fields: list[DigestField] = Field(default_factory=list, max_length=40)
    response_codes: list[str] = Field(default_factory=list, max_length=15)
    response_fields: list[DigestField] = Field(default_factory=list, max_length=40)
    security: list[str] = Field(
        default_factory=list, description="Effective security scheme names; [] means public."
    )
    security_source: Literal["operation", "global", "none"] = "none"


class DigestSecurityScheme(_Digest):
    name: str = Field(max_length=100)
    type: Literal["http", "apiKey", "oauth2", "openIdConnect", "mutualTLS", "unknown"]
    scheme: str | None = Field(default=None, max_length=30)
    location: Literal["header", "query", "cookie"] | None = None
    param_name: str | None = Field(default=None, max_length=100)


class OpenAPIDigest(_Digest):
    title: str = Field(max_length=200)
    api_version: str = Field(max_length=50)
    openapi_version: str = Field(max_length=20)
    security_schemes: list[DigestSecurityScheme] = Field(default_factory=list)
    operations: list[DigestOperation]
    servers_ignored: int = Field(0, description="Server URLs are never shown to agents.")
    warnings: list[str] = Field(default_factory=list)
    source_sha256: str

    def operation(self, ref: str) -> DigestOperation | None:
        return next((op for op in self.operations if op.ref == ref), None)

    def batches(self, size: int) -> list[OpenAPIDigest]:
        return [
            self.model_copy(update={"operations": self.operations[i : i + size]})
            for i in range(0, len(self.operations), size)
        ]


class ReconInput(BaseModel):
    """What the Recon agent receives: one batch of the digest."""

    model_config = ConfigDict(extra="forbid")

    source_name: str = Field(max_length=200)
    digest: OpenAPIDigest = Field(description="Operations of this batch only.")


# --------------------------------------------------------------------------------------------
# Recon agent output
# --------------------------------------------------------------------------------------------


class InventoryParameter(StrictModel):
    name: ShortText
    location: ParamLocation
    data_type: DataType
    required: bool
    semantic: ParamSemantic
    user_controlled: bool


class InventoryField(StrictModel):
    name: ShortText
    data_type: DataType
    sensitivity: Sensitivity


class InventoryEndpoint(StrictModel):
    ref: Ref
    method: HttpMethod
    path: PathText
    summary: Text
    auth_required: bool
    auth_schemes: list[ShortText] = Field(max_length=5)
    parameters: list[InventoryParameter] = Field(max_length=40)
    request_fields: list[InventoryField] = Field(max_length=40)
    response_fields: list[InventoryField] = Field(max_length=40)


class APIInventory(StrictModel):
    endpoints: list[InventoryEndpoint] = Field(max_length=25)
    observations: list[Text] = Field(max_length=8)
