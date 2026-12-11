"""Bootstrap helpers for the service CLI."""

from __future__ import annotations

import asyncio
from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import select

from .config import ServiceSettings
from .db import create_engine, create_session_factory
from .models import Membership, Tenant
from .rbac import Role, parse_role


class BootstrapError(RuntimeError):
    """Raised when a bootstrap command cannot complete."""


def alembic_config(settings: ServiceSettings) -> Config:
    """Build an Alembic config bound to the packaged migrations."""
    config = Config()
    config.set_main_option(
        "script_location",
        str(Path(__file__).resolve().parents[1] / "migrations"),
    )
    config.attributes["db_url"] = settings.normalized_database_url
    return config


def run_migrations(settings: ServiceSettings) -> None:
    """Apply all pending migrations to the service database."""
    command.upgrade(alembic_config(settings), "head")


async def init_db(settings: ServiceSettings) -> None:
    """Create or upgrade the service schema."""
    # Alembic owns its event loop; keep it off the caller's loop.
    await asyncio.to_thread(run_migrations, settings)


async def create_tenant(
    settings: ServiceSettings,
    *,
    slug: str,
    name: str,
    admin_subject: str,
) -> None:
    """Create a tenant and its first administrator membership."""
    await init_db(settings)
    engine = create_engine(settings)
    try:
        sessions = create_session_factory(engine)
        async with sessions() as session:
            existing = await session.scalar(select(Tenant).where(Tenant.slug == slug))
            if existing is not None:
                raise BootstrapError(f"Tenant {slug!r} already exists")
            tenant = Tenant(slug=slug, name=name)
            session.add(tenant)
            await session.flush()
            session.add(
                Membership(
                    tenant_id=tenant.id,
                    subject=admin_subject,
                    role=Role.ADMINISTRATOR.value,
                )
            )
            await session.commit()
    finally:
        await engine.dispose()


async def add_member(
    settings: ServiceSettings,
    *,
    tenant_slug: str,
    subject: str,
    role_value: str,
) -> None:
    """Add or update a tenant membership."""
    role = parse_role(role_value)
    engine = create_engine(settings)
    try:
        sessions = create_session_factory(engine)
        async with sessions() as session:
            tenant = await session.scalar(select(Tenant).where(Tenant.slug == tenant_slug))
            if tenant is None:
                raise BootstrapError(f"Tenant {tenant_slug!r} does not exist")
            membership = await session.scalar(
                select(Membership).where(
                    Membership.tenant_id == tenant.id,
                    Membership.subject == subject,
                )
            )
            if membership is None:
                session.add(Membership(tenant_id=tenant.id, subject=subject, role=role.value))
            else:
                membership.role = role.value
            await session.commit()
    finally:
        await engine.dispose()
