"""Alembic environment: synchronous migrations against the application's database."""

from __future__ import annotations

from alembic import context
from sqlalchemy import create_engine, pool

from aisec_api.db import models  # noqa: F401 - registers every table on the metadata
from aisec_api.db.base import Base
from aisec_api.settings import ApiSettings

target_metadata = Base.metadata


def _url():  # type: ignore[no-untyped-def]
    override = context.config.attributes.get("url")
    return override or ApiSettings().sqlalchemy_url()


def run_migrations_offline() -> None:
    context.configure(
        url=str(_url()), target_metadata=target_metadata, literal_binds=True, compare_type=True
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    engine = create_engine(_url(), poolclass=pool.NullPool)
    with engine.connect() as connection:
        context.configure(connection=connection, target_metadata=target_metadata, compare_type=True)
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
