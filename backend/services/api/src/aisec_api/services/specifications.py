"""Import of OpenAPI descriptions: untrusted input, parsed deterministically, never fetched."""

from __future__ import annotations

import hashlib

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload
from starlette.concurrency import run_in_threadpool

from aisec_api.db.models import ApiEndpoint, ApiSpecification, Target
from aisec_api.redaction import redact_document
from aisec_api.schemas import EndpointOut, SpecificationImport, SpecificationOut
from aisec_api.services.errors import Unprocessable
from aisec_api.services.targets import get_target
from aisec_worker.contracts.recon import OpenAPIDigest
from aisec_worker.errors import UntrustedInputError
from aisec_worker.openapi import parse_openapi


def to_out(spec: ApiSpecification, target_id: str, *, created: bool) -> SpecificationOut:
    return SpecificationOut(
        id=spec.id,
        target_id=target_id,
        name=spec.name,
        title=spec.title,
        api_version=spec.api_version,
        openapi_version=spec.openapi_version,
        sha256=spec.sha256,
        size_bytes=spec.size_bytes,
        operation_count=spec.operation_count,
        warnings=list(spec.warnings),
        imported_by=spec.imported_by,
        imported_at=spec.imported_at,
        created=created,
        endpoints=[EndpointOut.model_validate(e) for e in spec.endpoints],
    )


async def import_specification(
    session: AsyncSession, body: SpecificationImport, *, actor: str, max_bytes: int
) -> tuple[ApiSpecification, Target, bool]:
    target = await get_target(session, body.target_id)
    raw = body.content.encode("utf-8")
    if len(raw) > max_bytes:
        raise Unprocessable(
            f"specification is {len(raw)} bytes; the limit is {max_bytes}", code="too_large"
        )
    try:  # CPU-bound and hostile-input-hardened: off the event loop
        digest: OpenAPIDigest = await run_in_threadpool(parse_openapi, raw, max_bytes=max_bytes)
    except UntrustedInputError as exc:
        raise Unprocessable(exc.message, code=exc.code) from exc
    if not digest.operations:
        raise Unprocessable("the specification defines no operations", code="no_operations")
    sha = hashlib.sha256(raw).hexdigest()
    existing = await session.scalar(
        select(ApiSpecification)
        .options(selectinload(ApiSpecification.endpoints))
        .where(ApiSpecification.target_pk == target.id, ApiSpecification.sha256 == sha)
    )
    if existing is not None:
        return existing, target, False
    spec = ApiSpecification(
        target_pk=target.id,
        name=body.name,
        title=digest.title,
        api_version=digest.api_version,
        openapi_version=digest.openapi_version,
        sha256=sha,
        size_bytes=len(raw),
        content=redact_document(body.content),  # no tokens/keys at rest; YAML stays valid
        operation_count=len(digest.operations),
        warnings=list(digest.warnings)[:50],
        imported_by=actor,
    )
    spec.endpoints = [
        ApiEndpoint(
            ref=op.ref,
            method=op.method,
            path=op.path,
            operation_id=op.operation_id,
            summary=op.summary,
            tags=list(op.tags),
            auth_required=bool(op.security),
            parameters=[p.model_dump(mode="json") for p in op.parameters],
            request_fields=[f.model_dump(mode="json") for f in op.request_fields],
        )
        for op in digest.operations
    ]
    session.add(spec)
    await session.flush()
    return spec, target, True
