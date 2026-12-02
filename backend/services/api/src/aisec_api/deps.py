"""Request-scoped dependencies: database session, request context, authentication, roles."""

from __future__ import annotations

import re
import uuid
from collections.abc import AsyncIterator, Callable, Coroutine
from dataclasses import dataclass
from typing import Any

from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.ext.asyncio import AsyncSession

from aisec_api.db.models import Role
from aisec_api.db.session import Database
from aisec_api.security import audit
from aisec_api.security.auth import Principal, resolve
from aisec_api.services.errors import ApiError

_REQUEST_ID = re.compile(r"^[A-Za-z0-9_\-]{8,64}$")
bearer = HTTPBearer(auto_error=False)


class Unauthorized(ApiError):
    status_code, code = 401, "unauthorized"


class InsufficientRole(ApiError):
    status_code, code = 403, "forbidden"


@dataclass(frozen=True)
class RequestContext:
    request_id: str
    client_ip: str | None


def request_id_for(request: Request) -> str:
    supplied = request.headers.get("x-request-id", "")
    return supplied if _REQUEST_ID.fullmatch(supplied) else uuid.uuid4().hex


def context(request: Request) -> RequestContext:
    return RequestContext(
        request_id=getattr(request.state, "request_id", None) or request_id_for(request),
        client_ip=request.client.host if request.client else None,
    )


def database(request: Request) -> Database:
    return request.app.state.db


async def session(request: Request) -> AsyncIterator[AsyncSession]:
    async with database(request).session() as s:
        try:
            yield s
        except Exception:
            await s.rollback()
            raise


async def _audit_denial(db: Database, ctx: RequestContext, action: str, **details: Any) -> None:
    async with db.session() as s:
        await audit.record(
            s,
            actor=details.pop("actor", "anonymous"),
            action=action,
            outcome="denied",
            client_ip=ctx.client_ip,
            request_id=ctx.request_id,
            details=details,
        )
        await s.commit()


async def principal(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer),  # noqa: B008
) -> Principal:
    db, ctx = database(request), context(request)
    token = (
        credentials.credentials if credentials and credentials.scheme.lower() == "bearer" else ""
    )
    async with db.session() as s:
        who = await resolve(s, token) if token else None
        await s.commit()  # last_used_at
    if who is None:
        await _audit_denial(
            db,
            ctx,
            "auth.failed",
            path=request.url.path,
            method=request.method,
            reason="missing token" if not token else "invalid, expired or revoked token",
        )
        raise Unauthorized("missing or invalid bearer token")
    return who


def require(role: Role) -> Callable[..., Coroutine[Any, Any, Principal]]:
    async def dependency(request: Request, who: Principal = Depends(principal)) -> Principal:  # noqa: B008
        if not who.has(role):
            await _audit_denial(
                database(request),
                context(request),
                "authz.denied",
                actor=who.username,
                path=request.url.path,
                method=request.method,
                required=role.value,
                role=who.role.value,
            )
            raise InsufficientRole(f"this operation requires the {role.value} role")
        return who

    return dependency
