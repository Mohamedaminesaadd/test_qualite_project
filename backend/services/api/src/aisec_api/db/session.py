"""Engines and sessions: async for the API (non-blocking), sync for the scan worker."""

from __future__ import annotations

from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager, contextmanager

from sqlalchemy import URL, create_engine, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import Session, sessionmaker


class Database:
    def __init__(self, url: URL | str, *, pool_size: int = 5) -> None:
        self.url = url
        self.async_engine = create_async_engine(url, pool_pre_ping=True, pool_size=pool_size)
        self.sync_engine = create_engine(url, pool_pre_ping=True, pool_size=pool_size)
        self.async_sessions = async_sessionmaker(self.async_engine, expire_on_commit=False)
        self.sync_sessions = sessionmaker(self.sync_engine, expire_on_commit=False)

    @asynccontextmanager
    async def session(self) -> AsyncIterator[AsyncSession]:
        async with self.async_sessions() as session:
            yield session

    @contextmanager
    def sync_session(self) -> Iterator[Session]:
        with self.sync_sessions() as session:
            yield session

    async def ping(self) -> bool:
        try:
            async with self.async_engine.connect() as conn:
                await conn.execute(text("SELECT 1"))
            return True
        except Exception:
            return False

    async def dispose(self) -> None:
        await self.async_engine.dispose()
        self.sync_engine.dispose()
