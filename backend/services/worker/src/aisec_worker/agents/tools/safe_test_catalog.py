"""SafeTestCatalogTool: predefined, non-destructive test templates from the catalogue.

Returns only what the independently maintained safe testing catalogue defines:
technique identifiers, descriptions, applicable methods, detectors, constraints,
and payload *references with descriptions*. It never generates instructions,
never returns disabled or destructive techniques, and withholds payload values:
the generator refers to payloads by ``payload_ref`` and the execution gateway
resolves them.
"""

from __future__ import annotations

from typing import ClassVar, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from aisec_worker.agents.tools.common import ContextTool, ToolArgs
from aisec_worker.agents.tools.context import ToolFailure
from aisec_worker.contracts.common import HttpMethod, category_by_code


class SafeTestCatalogInput(ToolArgs):
    action: Literal["list", "get"]
    category: str | None = Field(
        default=None, max_length=60, description="e.g. 'API1' or 'API1:2023 ...'."
    )
    method: HttpMethod | None = None
    endpoint_ref: str | None = Field(
        default=None,
        pattern=r"^E\d{2,4}$",
        description="Only templates applicable to this endpoint.",
    )
    technique_id: str | None = Field(default=None, pattern=r"^api(10|[1-9])\.[a-z0-9_]{3,60}$")
    offset: int = Field(default=0, ge=0, le=500)
    limit: int = Field(default=10, ge=1, le=25)

    @field_validator("category")
    @classmethod
    def _known_category(cls, value: str | None) -> str | None:
        return category_by_code(value).value if value else None

    @model_validator(mode="after")
    def _id_for_get(self) -> SafeTestCatalogInput:
        if self.action == "get" and not self.technique_id:
            raise ValueError("technique_id is required for action 'get'")
        return self


class TemplateSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    technique_id: str
    category: str
    name: str
    description: str
    methods: list[str]
    detectors: list[str]


class PayloadReference(BaseModel):
    model_config = ConfigDict(extra="forbid")

    payload_ref: str
    description: str


class TemplateDetail(TemplateSummary):
    requires_two_user_profiles: bool
    requires_placeholder: str | None
    required_auth_profile: str | None
    allows_headers: bool
    allows_new_body_fields: bool
    max_requests: int
    payloads: list[PayloadReference]


class SafeTestCatalogOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    catalogue_id: str
    catalogue_version: str
    templates: list[TemplateSummary] | None = None
    total: int | None = None
    next_offset: int | None = None
    template: TemplateDetail | None = None


class SafeTestCatalogTool(ContextTool):
    name: str = "safe_test_catalog"
    description: str = (
        "Look up predefined, non-destructive test templates in the safe testing catalogue. "
        "action='list' (optional filters: category, method, endpoint_ref) returns technique ids "
        "and descriptions; action='get' with technique_id returns its constraints and payload refs."
    )
    args_schema: type[BaseModel] = SafeTestCatalogInput
    output_model: ClassVar[type[BaseModel]] = SafeTestCatalogOutput

    def execute(self, args: SafeTestCatalogInput) -> SafeTestCatalogOutput:
        catalogue = self.context.require_catalogue()
        out = SafeTestCatalogOutput(catalogue_id=catalogue.id, catalogue_version=catalogue.version)
        usable = {v.id for v in catalogue.views()}  # enabled and non-destructive only

        if args.action == "get":
            technique = catalogue.technique(args.technique_id or "")
            if technique is None or technique.id not in usable:
                raise ToolFailure(
                    "not_found", f"no usable template {args.technique_id!r} in the catalogue"
                )
            out.template = TemplateDetail(
                technique_id=technique.id,
                category=technique.category.value,
                name=technique.name,
                description=technique.description,
                methods=list(technique.methods),
                detectors=list(technique.detectors),
                requires_two_user_profiles=technique.requires_two_user_profiles,
                requires_placeholder=technique.requires_placeholder,
                required_auth_profile=technique.required_auth_profile,
                allows_headers=technique.allows_headers,
                allows_new_body_fields=technique.allows_new_body_fields,
                max_requests=technique.max_requests,
                payloads=[
                    PayloadReference(payload_ref=p.id, description=p.description)
                    for p in technique.payloads
                ],
            )
            return out

        method = args.method
        if args.endpoint_ref:
            method = self.context.endpoint(args.endpoint_ref).method
        matches = [
            v
            for v in catalogue.views()
            if (args.category is None or v.category.value == args.category)
            and (method is None or method in v.methods)
        ]
        page = matches[args.offset : args.offset + args.limit]
        out.templates = [
            TemplateSummary(
                technique_id=v.id,
                category=v.category.value,
                name=v.name,
                description=v.description,
                methods=list(v.methods),
                detectors=list(v.detectors),
            )
            for v in page
        ]
        out.total = len(matches)
        end = args.offset + len(page)
        out.next_offset = end if end < len(matches) else None
        return out
