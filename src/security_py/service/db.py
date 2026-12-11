"""Async database engine and session helpers."""

from __future__ import annotations

from typing import Any

from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from .config import ServiceSettings


def create_engine(settings: ServiceSettings) -> AsyncEngine:
    """Create an async engine with conservative pooling for the API/worker."""
    kwargs: dict[str, Any] = {"pool_pre_ping": True}
    if settings.is_postgres:
        kwargs.update({"pool_size": 5, "max_overflow": 10})
    return create_async_engine(settings.normalized_database_url, **kwargs)


def create_session_factory(engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    """Create a session factory with explicit commit control."""
    return async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
