"""Targets: the reviewed registry file, the demo target, and admin-registered lab targets."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from aisec_api.db.models import Target
from aisec_api.schemas import SpecificationSummary, TargetCreate, TargetOut
from aisec_api.services.errors import Conflict, NotFound, Unprocessable
from aisec_worker.contracts.common import OwaspApiCategory, category_by_code
from aisec_worker.demo.mock_lab import MOCK_TARGET_ID
from aisec_worker.enforcement import RegisteredTarget, TargetRegistry, load_targets
from aisec_worker.enforcement.targets import ALWAYS_DENIED_NETWORKS, parse_networks

ALL_CATEGORIES = [c.code for c in OwaspApiCategory]
REGISTRY_VALIDITY = timedelta(days=30)
DEMO_REGISTRATION = RegisteredTarget(
    target_id=MOCK_TARGET_ID,
    name="Mock Library API (simulated lab)",
    base_url="http://mock-library.lab:8080/",
    allowed_hosts=("mock-library.lab",),
    allowed_ports=(8080,),
    lab_networks=("10.77.250.0/24",),  # simulated: nothing is ever sent to this target
    path_prefixes=("/api",),
)


def to_out(target: Target) -> TargetOut:
    reg = target.registration
    return TargetOut(
        target_id=target.target_id,
        name=target.name,
        environment=target.environment,
        base_url=target.base_url,
        source=target.source,
        execution_mode=target.execution_mode,
        active=target.active,
        authorization_id=target.authorization_id,
        authorized_by=target.authorized_by,
        authorized_from=target.authorized_from,
        authorized_until=target.authorized_until,
        allowed_categories=list(target.allowed_categories),
        path_prefixes=list(reg.get("path_prefixes", [])),
        excluded_paths=list(reg.get("excluded_paths", [])),
        allowed_methods=list(reg.get("allowed_methods", [])),
        created_by=target.created_by,
        created_at=target.created_at,
        specifications=[
            SpecificationSummary.model_validate(s)
            for s in sorted(target.specifications, key=lambda s: s.id)
        ],
    )


def _row(
    registration: RegisteredTarget,
    *,
    source: str,
    mode: str,
    by: str,
    valid_from: datetime,
    valid_until: datetime,
    categories: list[str],
) -> Target:
    return Target(
        target_id=registration.target_id,
        name=registration.name,
        environment="lab",
        base_url=registration.base_url,
        registration=registration.model_dump(mode="json"),
        source=source,
        execution_mode=mode,
        active=True,
        authorization_id=f"auth-{registration.target_id}-{uuid.uuid4().hex[:8]}"[:64],
        authorized_by=by,
        authorized_from=valid_from,
        authorized_until=valid_until,
        allowed_categories=categories,
        created_by=by,
    )


async def sync_registry(
    session: AsyncSession, registry_path: Path | None, *, seed_demo: bool
) -> list[str]:
    """Upsert the reviewed registry's targets (and the demo target). Returns their ids."""
    now = datetime.now(UTC)
    entries: list[tuple[RegisteredTarget, str]] = []
    if registry_path is not None:
        registry = load_targets(registry_path)
        entries += [(registry.get(t), "lab") for t in registry.ids()]
    if seed_demo:
        entries.append((DEMO_REGISTRATION, "simulated"))
    synced = []
    for registration, mode in entries:
        existing = await session.scalar(
            select(Target).where(Target.target_id == registration.target_id)
        )
        if existing is None:
            session.add(
                _row(
                    registration,
                    source="registry",
                    mode=mode,
                    by="lab-registry",
                    valid_from=now - timedelta(minutes=1),
                    valid_until=now + REGISTRY_VALIDITY,
                    categories=ALL_CATEGORIES,
                )
            )
        elif existing.source == "registry":  # the reviewed file stays authoritative
            existing.registration = registration.model_dump(mode="json")
            existing.base_url, existing.name, existing.execution_mode = (
                registration.base_url,
                registration.name,
                mode,
            )
            existing.authorized_until = max(existing.authorized_until, now + REGISTRY_VALIDITY)
        synced.append(registration.target_id)
    await session.flush()
    return synced


async def list_targets(session: AsyncSession) -> list[TargetOut]:
    rows = await session.scalars(
        select(Target).options(selectinload(Target.specifications)).order_by(Target.target_id)
    )
    return [to_out(t) for t in rows]


async def get_target(session: AsyncSession, target_id: str) -> Target:
    target = await session.scalar(
        select(Target)
        .options(selectinload(Target.specifications))
        .where(Target.target_id == target_id)
    )
    if target is None:
        raise NotFound(f"target {target_id!r} is not registered")
    return target


async def create_target(
    session: AsyncSession, body: TargetCreate, *, actor: str, registry_path: Path | None
) -> Target:
    data: dict[str, Any] = body.model_dump(exclude={"authorization"})
    try:
        registration = RegisteredTarget.model_validate(data)
    except ValidationError as exc:
        raise Unprocessable(
            "target rejected by the lab registration rules: "
            + "; ".join(e["msg"] for e in exc.errors()[:5]),
            code="target_not_lab",
        ) from exc
    denied = parse_networks(ALWAYS_DENIED_NETWORKS)
    if registry_path is not None:
        denied = load_targets(registry_path).denied_networks
    try:
        TargetRegistry(registration, denied_networks=[str(n) for n in denied])
    except Exception as exc:  # ScopeViolation: overlaps a platform network
        raise Unprocessable(str(exc), code="target_network_denied") from exc
    try:
        categories = [category_by_code(c).code for c in body.authorization.allowed_categories]
    except (KeyError, ValueError) as exc:
        raise Unprocessable(f"unknown OWASP API category: {exc}", code="bad_category") from exc
    if await session.scalar(select(Target.id).where(Target.target_id == registration.target_id)):
        raise Conflict(f"target {registration.target_id!r} already exists")
    target = _row(
        registration,
        source="api",
        mode="lab",
        by=actor,
        valid_from=body.authorization.valid_from,
        valid_until=body.authorization.valid_until,
        categories=categories,
    )
    session.add(target)
    await session.flush()
    await session.refresh(target, attribute_names=["specifications"])
    return target
