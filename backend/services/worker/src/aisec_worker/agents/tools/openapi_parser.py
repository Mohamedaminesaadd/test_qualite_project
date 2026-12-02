"""OpenAPIParserTool: structured views of an imported API description.

The agent names a *registered* spec (``spec_id``) and a view. It can never pass
a file path, URL or raw content: specs are registered by code when they are
imported, and parsed with the hostile-input-safe parser
(``aisec_worker.openapi``: JSON or YAML, size and complexity limits, external
``$ref`` never fetched, server URLs removed, text sanitised).

Views
    overview   title, versions, operation count, security schemes, parser warnings
    operations a page of operation summaries (ref, method, path, auth, parameter count)
    operation  one operation in full: parameters, request schema fields and content
               types, response codes and fields, effective authentication
    security   security schemes and each operation's authentication requirement
"""

from __future__ import annotations

from typing import ClassVar, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from aisec_worker.agents.tools.common import ContextTool, ToolArgs
from aisec_worker.agents.tools.context import ToolFailure
from aisec_worker.contracts.recon import DigestOperation, DigestSecurityScheme


class OpenAPIParserInput(ToolArgs):
    spec_id: str = Field(pattern=r"^[A-Za-z0-9_\-]{1,32}$", description="Registered spec id.")
    view: Literal["overview", "operations", "operation", "security"]
    operation_ref: str | None = Field(
        default=None, pattern=r"^E\d{2,4}$", description="For view=operation."
    )
    offset: int = Field(default=0, ge=0, le=10_000)
    limit: int = Field(default=10, ge=1, le=25)

    @model_validator(mode="after")
    def _ref_for_operation(self) -> OpenAPIParserInput:
        if self.view == "operation" and not self.operation_ref:
            raise ValueError("operation_ref is required for view 'operation'")
        return self


class SpecOverview(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str
    api_version: str
    openapi_version: str
    operation_count: int
    security_scheme_names: list[str]
    servers_ignored: int
    warnings: list[str]


class OperationSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ref: str
    method: str
    path: str
    summary: str | None
    auth_required: bool
    parameter_count: int
    request_field_count: int


class OperationSecurity(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ref: str
    auth_required: bool
    schemes: list[str]
    source: str


class OpenAPIParserOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    spec_id: str
    view: str
    overview: SpecOverview | None = None
    operations: list[OperationSummary] | None = None
    total: int | None = None
    next_offset: int | None = None
    operation: DigestOperation | None = None
    security_schemes: list[DigestSecurityScheme] | None = None
    operation_security: list[OperationSecurity] | None = None


class OpenAPIParserTool(ContextTool):
    name: str = "openapi_parser"
    description: str = (
        "Read the imported API description of this scan. Views: 'overview' (title, counts, "
        "warnings), 'operations' (paged list of ref/method/path), 'operation' (one operation by "
        "ref with parameters, request schema fields, responses and authentication) and "
        "'security' (schemes and per-operation authentication). Use the spec_id given in the task."
    )
    args_schema: type[BaseModel] = OpenAPIParserInput
    output_model: ClassVar[type[BaseModel]] = OpenAPIParserOutput

    def execute(self, args: OpenAPIParserInput) -> OpenAPIParserOutput:
        digest = self.context.digest(args.spec_id)
        out = OpenAPIParserOutput(spec_id=args.spec_id, view=args.view)
        if args.view == "overview":
            out.overview = SpecOverview(
                title=digest.title,
                api_version=digest.api_version,
                openapi_version=digest.openapi_version,
                operation_count=len(digest.operations),
                security_scheme_names=[s.name for s in digest.security_schemes],
                servers_ignored=digest.servers_ignored,
                warnings=digest.warnings,
            )
        elif args.view == "operations":
            page = digest.operations[args.offset : args.offset + args.limit]
            out.operations = [
                OperationSummary(
                    ref=op.ref,
                    method=op.method,
                    path=op.path,
                    summary=op.summary,
                    auth_required=bool(op.security),
                    parameter_count=len(op.parameters),
                    request_field_count=len(op.request_fields),
                )
                for op in page
            ]
            out.total = len(digest.operations)
            end = args.offset + len(page)
            out.next_offset = end if end < len(digest.operations) else None
        elif args.view == "operation":
            operation = digest.operation(args.operation_ref or "")
            if operation is None:
                raise ToolFailure(
                    "not_found", f"operation {args.operation_ref} does not exist in {args.spec_id}"
                )
            out.operation = operation
        else:
            out.security_schemes = list(digest.security_schemes)
            out.operation_security = [
                OperationSecurity(
                    ref=op.ref,
                    auth_required=bool(op.security),
                    schemes=op.security,
                    source=op.security_source,
                )
                for op in digest.operations
            ]
        return out
