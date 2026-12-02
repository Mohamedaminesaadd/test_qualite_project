"""Bearer-token authentication and role-based authorization.

Tokens are random 256-bit values (``aisec_<base64url>``). Only their SHA-256 digest
is stored, so a database leak does not reveal usable tokens; a slow password hash is
unnecessary for values with this much entropy. Roles are ordered:
viewer < analyst < approver < admin.
"""

from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from aisec_api.db.models import ApiToken, Role, User

TOKEN_PREFIX = "aisec_"
ROLE_RANK = {Role.VIEWER: 0, Role.ANALYST: 1, Role.APPROVER: 2, Role.ADMIN: 3}


def new_token() -> str:
    return TOKEN_PREFIX + secrets.token_urlsafe(32)


def token_digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


@dataclass(frozen=True)
class Principal:
    user_id: int
    username: str
    role: Role
    token_id: int

    def has(self, role: Role) -> bool:
        return ROLE_RANK[self.role] >= ROLE_RANK[role]


async def resolve(session: AsyncSession, token: str) -> Principal | None:
    if not token or len(token) > 200:
        return None
    row = (
        await session.execute(
            select(ApiToken, User)
            .join(User, User.id == ApiToken.user_id)
            .where(ApiToken.token_sha256 == token_digest(token))
        )
    ).first()
    if row is None:
        return None
    api_token, user = row
    now = datetime.now(UTC)
    if not user.active or api_token.revoked_at is not None:
        return None
    if api_token.expires_at is not None and api_token.expires_at <= now:
        return None
    api_token.last_used_at = now
    return Principal(user.id, user.username, user.role, api_token.id)


async def ensure_user(session: AsyncSession, username: str, role: Role) -> User:
    user = await session.scalar(select(User).where(User.username == username))
    if user is None:
        user = User(username=username, role=role, active=True)
        session.add(user)
        await session.flush()
    return user


async def issue_token(
    session: AsyncSession,
    user: User,
    *,
    name: str,
    token: str | None = None,
    expires_at: datetime | None = None,
) -> str:
    """Store a token's digest. Returns the token (shown once, never stored)."""
    value = token or new_token()
    digest = token_digest(value)
    existing = await session.scalar(select(ApiToken).where(ApiToken.token_sha256 == digest))
    if existing is None:
        session.add(
            ApiToken(
                user_id=user.id,
                name=name,
                token_prefix=value[:12],
                token_sha256=digest,
                expires_at=expires_at,
            )
        )
        await session.flush()
    return value
