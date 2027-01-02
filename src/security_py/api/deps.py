"""FastAPI dependencies: database sessions, authentication, and tenancy."""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass
from typing import Annotated, cast

from fastapi import Depends, HTTPException, Path, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from ..service.artifacts import ArtifactStore
from ..service.auth import AuthenticationError, Principal, authenticate_token
from ..service.config import ServiceSettings
from ..service.metrics import ServiceMetrics
from ..service.models import Membership, Repository, Tenant
from ..service.rbac import Permission, Role, has_permission, parse_role
from ..service.revocation import is_token_revoked, token_jti
from . import csrf

bearer_scheme = HTTPBearer(auto_error=False)
BearerCredentials = Annotated[HTTPAuthorizationCredentials | None, Depends(bearer_scheme)]
_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "TRACE"})


@dataclass(frozen=True)
class TenantAccess:
    """Authorized tenant context attached to a request."""

    tenant: Tenant
    subject: str
    role: Role
    permissions: frozenset[Permission]


def get_settings(request: Request) -> ServiceSettings:
    return cast(ServiceSettings, request.app.state.settings)


def get_session_factory(request: Request) -> async_sessionmaker[AsyncSession]:
    return cast(async_sessionmaker[AsyncSession], request.app.state.session_factory)


async def get_session(request: Request) -> AsyncIterator[AsyncSession]:
    factory = get_session_factory(request)
    async with factory() as session:
        yield session


SettingsDep = Annotated[ServiceSettings, Depends(get_settings)]
SessionDep = Annotated[AsyncSession, Depends(get_session)]


def get_artifact_store(request: Request) -> ArtifactStore:
    return cast(ArtifactStore, request.app.state.artifact_store)


ArtifactStoreDep = Annotated[ArtifactStore, Depends(get_artifact_store)]


def get_metrics(request: Request) -> ServiceMetrics:
    return cast(ServiceMetrics, request.app.state.metrics)


MetricsDep = Annotated[ServiceMetrics, Depends(get_metrics)]


async def principal_from_token(
    token: str,
    settings: ServiceSettings,
    session: AsyncSession | None = None,
) -> Principal:
    try:
        principal = await authenticate_token(token, settings)
    except AuthenticationError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc
    if session is not None and await is_token_revoked(session, token_jti(principal)):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token has been revoked",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return principal


async def get_principal(
    request: Request,
    credentials: BearerCredentials,
    settings: SettingsDep,
    session: SessionDep,
) -> Principal:
    """Authenticate API requests with a bearer token or browser session.

    Bearer clients do not need CSRF protection. Cookie-authenticated browser
    mutations must echo the double-submit token in ``X-CSRF-Token``.
    """
    if credentials is not None and credentials.credentials:
        return await principal_from_token(credentials.credentials, settings, session)
    cookie = request.cookies.get(settings.session_cookie_name)
    if cookie:
        principal = await principal_from_token(cookie, settings, session)
        if request.method.upper() not in _SAFE_METHODS:
            csrf.verify_header(request, settings)
        return principal
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Missing bearer token",
        headers={"WWW-Authenticate": "Bearer"},
    )


async def get_dashboard_principal(
    request: Request,
    credentials: BearerCredentials,
    settings: SettingsDep,
    session: SessionDep,
) -> Principal:
    """Accept a bearer token or the read-only dashboard session cookie."""
    if credentials is not None and credentials.credentials:
        return await principal_from_token(credentials.credentials, settings, session)
    cookie = request.cookies.get(settings.session_cookie_name)
    if cookie:
        return await principal_from_token(cookie, settings, session)
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Authentication required",
        headers={"WWW-Authenticate": "Bearer"},
    )


PrincipalDep = Annotated[Principal, Depends(get_principal)]
DashboardPrincipalDep = Annotated[Principal, Depends(get_dashboard_principal)]


async def _resolve_tenant_access(
    session: AsyncSession,
    *,
    tenant_slug: str,
    subject: str,
    permission: Permission,
) -> TenantAccess:
    tenant = await session.scalar(select(Tenant).where(Tenant.slug == tenant_slug))
    if tenant is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Tenant not found")

    membership = await session.scalar(
        select(Membership).where(
            Membership.tenant_id == tenant.id,
            Membership.subject == subject,
        )
    )
    if membership is None:
        # Do not disclose that the tenant exists to a non-member.
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Tenant not found")

    role = parse_role(membership.role)
    permissions = frozenset(
        candidate for candidate in Permission if has_permission(role, candidate)
    )
    if permission not in permissions:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Role {role.value!r} cannot {permission.value}",
        )
    return TenantAccess(
        tenant=tenant,
        subject=subject,
        role=role,
        permissions=permissions,
    )


def require_permission(
    permission: Permission,
) -> Callable[..., Awaitable[TenantAccess]]:
    """Build a dependency that authenticates and authorizes a tenant request."""

    async def dependency(
        principal: PrincipalDep,
        session: SessionDep,
        tenant: str = Path(min_length=1, max_length=64),
    ) -> TenantAccess:
        return await _resolve_tenant_access(
            session,
            tenant_slug=tenant,
            subject=principal.subject,
            permission=permission,
        )

    return dependency


async def resolve_repository(
    session: AsyncSession,
    access: TenantAccess,
    slug: str,
) -> Repository:
    repository = await session.scalar(
        select(Repository).where(
            Repository.tenant_id == access.tenant.id,
            Repository.slug == slug,
        )
    )
    if repository is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Repository not found")
    return repository


async def ensure_tenant_member(
    session: AsyncSession,
    *,
    tenant_slug: str,
    subject: str,
    permission: Permission,
) -> TenantAccess:
    """Resolve access for the cookie-authenticated dashboard route."""
    return await _resolve_tenant_access(
        session,
        tenant_slug=tenant_slug,
        subject=subject,
        permission=permission,
    )


def repository_id_or_404(value: uuid.UUID | None) -> uuid.UUID:
    if value is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Resource not found")
    return value
