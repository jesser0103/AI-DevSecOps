"""Bootstrap helpers for the service CLI."""

from __future__ import annotations

from sqlalchemy import select

from .config import ServiceSettings
from .db import create_engine, create_schema, create_session_factory
from .models import Membership, Tenant
from .rbac import Role, parse_role


class BootstrapError(RuntimeError):
    """Raised when a bootstrap command cannot complete."""


async def init_db(settings: ServiceSettings) -> None:
    """Create the Phase 4 schema."""
    engine = create_engine(settings)
    try:
        await create_schema(engine)
    finally:
        await engine.dispose()


async def create_tenant(
    settings: ServiceSettings,
    *,
    slug: str,
    name: str,
    admin_subject: str,
) -> None:
    """Create a tenant and its first administrator membership."""
    engine = create_engine(settings)
    try:
        await create_schema(engine)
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
