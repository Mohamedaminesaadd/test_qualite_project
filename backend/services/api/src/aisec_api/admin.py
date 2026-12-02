"""`aisec-api-admin`: users and API tokens (tokens are printed once and stored only as hashes)."""

from __future__ import annotations

import argparse
import asyncio
import sys
from datetime import UTC, datetime, timedelta

from sqlalchemy import select, update

from aisec_api.db.models import ApiToken, Role, User
from aisec_api.db.session import Database
from aisec_api.security import audit
from aisec_api.security.auth import ensure_user, issue_token
from aisec_api.settings import ApiSettings


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="aisec-api-admin")
    sub = parser.add_subparsers(dest="command", required=True)
    token = sub.add_parser("issue-token", help="create the user if needed and print a new token")
    token.add_argument("--user", required=True)
    token.add_argument("--role", choices=[r.value for r in Role], required=True)
    token.add_argument("--name", default="cli")
    token.add_argument("--days", type=int, default=90, help="validity (0 = no expiry)")
    revoke = sub.add_parser("revoke-tokens", help="revoke every token of a user")
    revoke.add_argument("--user", required=True)
    sub.add_parser("list-users")
    sub.add_parser("verify-audit", help="verify the hash chain of the audit log")
    return parser


async def _run(args: argparse.Namespace) -> int:
    db = Database(ApiSettings().sqlalchemy_url())
    try:
        async with db.session() as s:
            if args.command == "issue-token":
                user = await ensure_user(s, args.user, Role(args.role))
                if user.role != Role(args.role):
                    sys.stderr.write(
                        f"user {args.user} already exists with role {user.role.value}\n"
                    )
                    return 1
                expires = datetime.now(UTC) + timedelta(days=args.days) if args.days else None
                token = await issue_token(s, user, name=args.name, expires_at=expires)
                await audit.record(
                    s,
                    actor="admin-cli",
                    action="token.issued",
                    resource_type="user",
                    resource_id=args.user,
                    details={"role": args.role, "days": args.days},
                )
                await s.commit()
                sys.stdout.write(token + "\n")  # shown once; only its SHA-256 is stored
                return 0
            if args.command == "revoke-tokens":
                user = await s.scalar(select(User).where(User.username == args.user))
                if user is None:
                    sys.stderr.write(f"no user {args.user}\n")
                    return 1
                await s.execute(
                    update(ApiToken)
                    .where(ApiToken.user_id == user.id, ApiToken.revoked_at.is_(None))
                    .values(revoked_at=datetime.now(UTC))
                )
                await audit.record(
                    s,
                    actor="admin-cli",
                    action="token.revoked",
                    resource_type="user",
                    resource_id=args.user,
                )
                await s.commit()
                return 0
            if args.command == "list-users":
                for user in await s.scalars(select(User).order_by(User.username)):
                    sys.stdout.write(
                        f"{user.username}\t{user.role.value}\t"
                        f"{'active' if user.active else 'disabled'}\n"
                    )
                return 0
            ok, _rows, message = await audit.verify(s)
            sys.stdout.write(f"{'OK' if ok else 'TAMPERED'}: {message}\n")
            return 0 if ok else 1
    finally:
        await db.dispose()


def main() -> int:  # pragma: no cover - CLI entry point
    return asyncio.run(_run(_parser().parse_args()))
