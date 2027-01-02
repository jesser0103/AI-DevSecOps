"""HTTP API routes for the shared service."""

from __future__ import annotations

import json
import uuid
from collections import defaultdict
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Annotated, Any, Literal
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response, status
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy import and_, func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from ..service.artifacts import (
    ArtifactNotFoundError,
    artifact_storage_key,
    digest_bytes,
)
from ..service.audit import record_audit
from ..service.config import ScanPathError, ServiceSettings
from ..service.evidence import canonical_digest, verify_scan_evidence
from ..service.models import (
    Artifact,
    AuditEvent,
    Evidence,
    Finding,
    Membership,
    Override,
    PolicyReport,
    Repository,
    ScanJob,
    Tenant,
    utcnow,
)
from ..service.queue import CancellationError, cancel_scan_job, enqueue_scan
from ..service.rbac import Permission, Role
from ..service.revocation import RevocationError, revoke_principal
from ..service.workspace import InvalidCloneUrlError, validate_clone_url
from . import csrf, oidc
from .deps import (
    ArtifactStoreDep,
    DashboardPrincipalDep,
    MetricsDep,
    PrincipalDep,
    SessionDep,
    SettingsDep,
    TenantAccess,
    ensure_tenant_member,
    principal_from_token,
    require_permission,
    resolve_repository,
)
from .schemas import (
    ArtifactResponse,
    AuditEventResponse,
    AuthConfigResponse,
    BlockingFinding,
    CsrfResponse,
    DashboardResponse,
    EvidenceSummary,
    ExpiringOverride,
    FindingResponse,
    FindingUpdate,
    MemberCreate,
    MemberResponse,
    MemberUpdate,
    MeResponse,
    ModelUsage,
    OverrideCreate,
    OverrideResponse,
    Page,
    PolicyReportCounts,
    PolicyReportDashboard,
    PolicyReportIngestRequest,
    PolicyReportIngestResponse,
    PolicyReportIngestResult,
    PolicyReportInput,
    PolicyReportNamespaceSummary,
    PolicyReportResponse,
    PolicyReportResultResponse,
    PolicyReportScopeResponse,
    PolicyReportSummaryResponse,
    PolicyReportViolation,
    RepositoryCreate,
    RepositoryResponse,
    RepositoryRisk,
    ScanCreate,
    ScanJobResponse,
    SessionRequest,
    TenantMembershipResponse,
    VerifyResponse,
)

router = APIRouter(prefix="/api/v1")
page_router = APIRouter()
templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))

DEFAULT_PAGE_LIMIT = 50
MAX_PAGE_LIMIT = 200

ScanRead = Annotated[TenantAccess, Depends(require_permission(Permission.SCAN_READ))]
ScanCreateAccess = Annotated[TenantAccess, Depends(require_permission(Permission.SCAN_CREATE))]
FindingRead = Annotated[TenantAccess, Depends(require_permission(Permission.FINDING_READ))]
FindingUpdateAccess = Annotated[
    TenantAccess, Depends(require_permission(Permission.FINDING_UPDATE))
]
OverrideRead = Annotated[TenantAccess, Depends(require_permission(Permission.OVERRIDE_READ))]
OverrideManage = Annotated[TenantAccess, Depends(require_permission(Permission.OVERRIDE_MANAGE))]
MemberManage = Annotated[TenantAccess, Depends(require_permission(Permission.MEMBER_MANAGE))]
ReceiptRead = Annotated[TenantAccess, Depends(require_permission(Permission.RECEIPT_READ))]
PolicyReportRead = Annotated[
    TenantAccess, Depends(require_permission(Permission.POLICY_REPORT_READ))
]
PolicyReportWrite = Annotated[
    TenantAccess, Depends(require_permission(Permission.POLICY_REPORT_WRITE))
]
RepositoryManage = Annotated[
    TenantAccess, Depends(require_permission(Permission.REPOSITORY_MANAGE))
]
DashboardRead = Annotated[TenantAccess, Depends(require_permission(Permission.DASHBOARD_READ))]


# --------------------------------------------------------------------------- #
# Authentication
# --------------------------------------------------------------------------- #


def _apply_session_cookie(
    response: Response,
    settings: ServiceSettings,
    token: str,
    expires_at: object,
) -> None:
    max_age = 3600
    if isinstance(expires_at, (int, float)):
        remaining = int(float(expires_at) - datetime.now(UTC).timestamp())
        max_age = max(60, min(remaining, 86_400))
    response.set_cookie(
        settings.session_cookie_name,
        token,
        max_age=max_age,
        httponly=True,
        secure=settings.session_cookie_secure,
        samesite="lax",
        path="/",
    )
    response.delete_cookie(csrf.cookie_name(settings), path="/")


def _clear_oidc_txn(response: Response, settings: ServiceSettings) -> None:
    response.delete_cookie(oidc.txn_cookie_name(settings), path="/")


def _spa_error(code: str) -> RedirectResponse:
    allowed = {
        "invalid_state",
        "invalid_nonce",
        "invalid_token",
        "oidc_denied",
        "oidc_unavailable",
    }
    safe = code if code in allowed else "oidc_unavailable"
    return RedirectResponse(
        url=f"/app/sign-in?error={safe}",
        status_code=302,
        headers={"Cache-Control": "no-store"},
    )


@router.get("/auth/config", response_model=AuthConfigResponse)
async def auth_config(settings: SettingsDep) -> AuthConfigResponse:
    """Tell the SPA which sign-in methods are enabled. No secrets are returned."""
    return AuthConfigResponse(
        oidc_enabled=settings.oidc_enabled,
        dev_login_enabled=settings.dev_login_enabled,
    )


@router.post("/auth/session", response_model=MeResponse)
async def create_session(
    payload: SessionRequest,
    response: Response,
    settings: SettingsDep,
    session: SessionDep,
) -> MeResponse:
    """Exchange a bearer token for the browser session cookie."""
    if not settings.dev_login_enabled:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Local sign-in is disabled",
        )
    principal = await principal_from_token(payload.token, settings, session)
    await record_audit(
        session,
        actor=principal.subject,
        action="auth.sign_in",
        resource_type="session",
        detail={"method": "local"},
    )
    await session.commit()
    _apply_session_cookie(response, settings, payload.token, principal.claims.get("exp"))
    return MeResponse(subject=principal.subject, email=principal.email)


@router.get("/auth/oidc/login", response_class=RedirectResponse)
async def oidc_login(request: Request, settings: SettingsDep) -> RedirectResponse:
    """Start Authorization Code + PKCE. The provider token never reaches the SPA."""
    if not settings.oidc_enabled:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="OIDC is not configured")
    client = oidc.open_client(request)
    try:
        try:
            redirect, txn = await oidc.start_login(request, settings, client)
        except oidc.OidcError:
            return _spa_error("oidc_unavailable")
    finally:
        await client.aclose()
    redirect.set_cookie(
        oidc.txn_cookie_name(settings),
        txn,
        max_age=oidc.TXN_MAX_AGE_SECONDS,
        httponly=True,
        secure=settings.session_cookie_secure,
        samesite="lax",
        path="/",
    )
    redirect.headers["Cache-Control"] = "no-store"
    return redirect


@router.get("/auth/oidc/callback", response_class=RedirectResponse)
async def oidc_callback(
    request: Request,
    settings: SettingsDep,
    session: SessionDep,
) -> RedirectResponse:
    """Finish the code exchange and set the HttpOnly service session cookie."""
    if not settings.oidc_enabled:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="OIDC is not configured")
    client = oidc.open_client(request)
    try:
        try:
            login = await oidc.finish_login(request, settings, client)
        except oidc.OidcError as exc:
            failure = _spa_error(exc.code)
            _clear_oidc_txn(failure, settings)
            return failure
    finally:
        await client.aclose()
    await record_audit(
        session,
        actor=login.subject,
        action="auth.sign_in",
        resource_type="session",
        detail={"method": "oidc"},
    )
    await session.commit()
    redirect = RedirectResponse(
        url="/app/",
        status_code=302,
        headers={"Cache-Control": "no-store"},
    )
    _apply_session_cookie(redirect, settings, login.token, login.expires_at)
    _clear_oidc_txn(redirect, settings)
    return redirect


@router.get("/auth/csrf", response_model=CsrfResponse)
async def get_csrf_token(
    request: Request,
    response: Response,
    _principal: DashboardPrincipalDep,
    settings: SettingsDep,
) -> CsrfResponse:
    """Issue a CSRF token bound to the browser's session cookie."""
    token, issue_cookie = csrf.issue_token(request, settings)
    if issue_cookie:
        response.set_cookie(
            csrf.cookie_name(settings),
            token,
            max_age=csrf.COOKIE_MAX_AGE_SECONDS,
            httponly=True,
            secure=settings.session_cookie_secure,
            samesite="lax",
            path="/",
        )
    response.headers["Cache-Control"] = "no-store"
    return CsrfResponse(csrf_token=token)


@router.get("/me/tenants", response_model=list[TenantMembershipResponse])
async def list_my_tenants(
    principal: PrincipalDep,
    session: SessionDep,
) -> list[TenantMembershipResponse]:
    """List tenants the authenticated subject belongs to."""
    rows = (
        await session.execute(
            select(Tenant.slug, Tenant.name, Membership.role)
            .join(Membership, Membership.tenant_id == Tenant.id)
            .where(Membership.subject == principal.subject)
            .order_by(Tenant.slug)
        )
    ).all()
    return [TenantMembershipResponse(slug=slug, name=name, role=role) for slug, name, role in rows]


@router.post("/auth/revoke", status_code=status.HTTP_204_NO_CONTENT)
async def revoke_token(
    response: Response,
    principal: PrincipalDep,
    session: SessionDep,
    settings: SettingsDep,
) -> Response:
    """Revoke the current bearer token before its natural expiry."""
    try:
        await revoke_principal(session, principal)
    except RevocationError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc
    response.delete_cookie(settings.session_cookie_name, path="/")
    response.delete_cookie(csrf.cookie_name(settings), path="/")
    response.status_code = status.HTTP_204_NO_CONTENT
    return response


@router.post("/auth/logout", status_code=status.HTTP_204_NO_CONTENT)
async def logout(
    request: Request,
    response: Response,
    principal: DashboardPrincipalDep,
    session: SessionDep,
    settings: SettingsDep,
) -> Response:
    """Revoke the current token when possible and clear browser cookies.

    Cookie-authenticated logout requires the SPA CSRF header; a bearer-token
    caller is already protected from browser CSRF.
    """
    authorization = request.headers.get("authorization", "")
    if not authorization.lower().startswith("bearer "):
        csrf.verify_header(request, settings)
    try:
        await revoke_principal(session, principal)
    except RevocationError:
        # Tokens without a jti cannot be revoked, but the cookies are still cleared.
        pass
    method = "bearer" if authorization.lower().startswith("bearer ") else "browser"
    await record_audit(
        session,
        actor=principal.subject,
        action="auth.sign_out",
        resource_type="session",
        detail={"method": method},
    )
    await session.commit()
    response.delete_cookie(settings.session_cookie_name, path="/")
    response.delete_cookie(csrf.cookie_name(settings), path="/")
    response.status_code = status.HTTP_204_NO_CONTENT
    return response


@router.get("/me", response_model=MeResponse)
async def get_me(principal: PrincipalDep) -> MeResponse:
    return MeResponse(subject=principal.subject, email=principal.email)


# --------------------------------------------------------------------------- #
# Repositories
# --------------------------------------------------------------------------- #


@router.post(
    "/tenants/{tenant}/repositories",
    response_model=RepositoryResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_repository(
    payload: RepositoryCreate,
    settings: SettingsDep,
    session: SessionDep,
    access: RepositoryManage,
) -> Repository:
    source_path: str | None = None
    clone_url: str | None = None
    if payload.source_path is not None:
        try:
            source_path = str(settings.resolve_scan_path(payload.source_path))
        except (ScanPathError, FileNotFoundError, OSError) as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)
            ) from exc
    else:
        assert payload.clone_url is not None
        try:
            clone_url = validate_clone_url(
                payload.clone_url,
                allow_local=settings.allow_local_git,
                allow_insecure=settings.allow_insecure_git,
            )
        except InvalidCloneUrlError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)
            ) from exc

    existing = await session.scalar(
        select(Repository).where(
            Repository.tenant_id == access.tenant.id,
            Repository.slug == payload.slug,
        )
    )
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT, detail="Repository already exists"
        )

    repository = Repository(
        tenant_id=access.tenant.id,
        slug=payload.slug,
        source_path=source_path,
        clone_url=clone_url,
        default_branch=payload.default_branch,
    )
    session.add(repository)
    await session.commit()
    await session.refresh(repository)
    return repository


@router.get(
    "/tenants/{tenant}/repositories",
    response_model=Page[RepositoryResponse],
)
async def list_repositories(
    session: SessionDep,
    access: ScanRead,
    limit: int = Query(default=DEFAULT_PAGE_LIMIT, ge=1, le=MAX_PAGE_LIMIT),
    offset: int = Query(default=0, ge=0),
) -> Page[RepositoryResponse]:
    condition = Repository.tenant_id == access.tenant.id
    total = await session.scalar(select(func.count()).select_from(Repository).where(condition))
    rows = await session.scalars(
        select(Repository)
        .where(condition)
        .order_by(Repository.slug, Repository.id)
        .limit(limit)
        .offset(offset)
    )
    items = [RepositoryResponse.model_validate(repository) for repository in rows]
    return Page.build(
        items,
        total=int(total or 0),
        limit=limit,
        offset=offset,
    )


# --------------------------------------------------------------------------- #
# Members
# --------------------------------------------------------------------------- #


class LastAdministratorError(RuntimeError):
    """Raised when an operation would leave a tenant without an administrator."""


async def _lock_tenant(session: AsyncSession, access: TenantAccess) -> None:
    """Serialize membership mutations so last-admin checks cannot race."""
    await session.scalar(select(Tenant).where(Tenant.id == access.tenant.id).with_for_update())


async def _has_other_administrator(
    session: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    excluding: Membership,
) -> bool:
    count = await session.scalar(
        select(func.count())
        .select_from(Membership)
        .where(
            Membership.tenant_id == tenant_id,
            Membership.role == Role.ADMINISTRATOR.value,
            Membership.id != excluding.id,
        )
    )
    return int(count or 0) > 0


async def _upsert_membership(
    session: AsyncSession,
    access: TenantAccess,
    *,
    subject: str,
    role: Role,
) -> tuple[Membership, bool]:
    await _lock_tenant(session, access)
    existing = await session.scalar(
        select(Membership).where(
            Membership.tenant_id == access.tenant.id,
            Membership.subject == subject,
        )
    )
    if existing is not None:
        if (
            existing.role == Role.ADMINISTRATOR.value
            and role is not Role.ADMINISTRATOR
            and not await _has_other_administrator(
                session, tenant_id=access.tenant.id, excluding=existing
            )
        ):
            raise LastAdministratorError
        previous_role = existing.role
        existing.role = role.value
        await record_audit(
            session,
            actor=access.subject,
            action="member.updated",
            resource_type="member",
            resource_id=str(existing.id),
            tenant_id=access.tenant.id,
            detail={"subject": subject, "role": role.value, "previous_role": previous_role},
        )
        await session.commit()
        await session.refresh(existing)
        return existing, False

    membership = Membership(
        tenant_id=access.tenant.id,
        subject=subject,
        role=role.value,
    )
    session.add(membership)
    try:
        await session.flush()
        await record_audit(
            session,
            actor=access.subject,
            action="member.created",
            resource_type="member",
            resource_id=str(membership.id),
            tenant_id=access.tenant.id,
            detail={"subject": subject, "role": role.value},
        )
        await session.commit()
    except IntegrityError:
        await session.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Member already exists",
        ) from None
    await session.refresh(membership)
    return membership, True


async def _resolve_membership(
    session: AsyncSession,
    access: TenantAccess,
    member_id: uuid.UUID,
) -> Membership:
    membership = await session.scalar(
        select(Membership).where(
            Membership.tenant_id == access.tenant.id,
            Membership.id == member_id,
        )
    )
    if membership is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Member not found")
    return membership


async def _change_member_role(
    session: AsyncSession,
    access: TenantAccess,
    member_id: uuid.UUID,
    role: Role,
) -> Membership:
    await _lock_tenant(session, access)
    membership = await _resolve_membership(session, access, member_id)
    if (
        membership.role == Role.ADMINISTRATOR.value
        and role is not Role.ADMINISTRATOR
        and not await _has_other_administrator(
            session, tenant_id=access.tenant.id, excluding=membership
        )
    ):
        raise LastAdministratorError
    previous_role = membership.role
    membership.role = role.value
    await record_audit(
        session,
        actor=access.subject,
        action="member.updated",
        resource_type="member",
        resource_id=str(membership.id),
        tenant_id=access.tenant.id,
        detail={
            "subject": membership.subject,
            "role": role.value,
            "previous_role": previous_role,
        },
    )
    await session.commit()
    await session.refresh(membership)
    return membership


async def _delete_member(
    session: AsyncSession,
    access: TenantAccess,
    member_id: uuid.UUID,
) -> None:
    await _lock_tenant(session, access)
    membership = await _resolve_membership(session, access, member_id)
    if membership.role == Role.ADMINISTRATOR.value and not await _has_other_administrator(
        session, tenant_id=access.tenant.id, excluding=membership
    ):
        raise LastAdministratorError
    member_id_text = str(membership.id)
    member_subject = membership.subject
    member_role = membership.role
    await session.delete(membership)
    await record_audit(
        session,
        actor=access.subject,
        action="member.deleted",
        resource_type="member",
        resource_id=member_id_text,
        tenant_id=access.tenant.id,
        detail={"subject": member_subject, "role": member_role},
    )
    await session.commit()


@router.get("/tenants/{tenant}/members", response_model=Page[MemberResponse])
async def list_members(
    session: SessionDep,
    access: MemberManage,
    limit: int = Query(default=DEFAULT_PAGE_LIMIT, ge=1, le=MAX_PAGE_LIMIT),
    offset: int = Query(default=0, ge=0),
) -> Page[MemberResponse]:
    condition = Membership.tenant_id == access.tenant.id
    total = await session.scalar(select(func.count()).select_from(Membership).where(condition))
    rows = await session.scalars(
        select(Membership)
        .where(condition)
        .order_by(Membership.subject, Membership.id)
        .limit(limit)
        .offset(offset)
    )
    items = [MemberResponse.model_validate(membership) for membership in rows]
    return Page.build(
        items,
        total=int(total or 0),
        limit=limit,
        offset=offset,
    )


@router.post(
    "/tenants/{tenant}/members",
    response_model=MemberResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_member(
    payload: MemberCreate,
    response: Response,
    session: SessionDep,
    access: MemberManage,
) -> Membership:
    try:
        membership, created = await _upsert_membership(
            session, access, subject=payload.subject, role=payload.role
        )
    except LastAdministratorError:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Tenant must keep at least one administrator",
        ) from None
    response.status_code = status.HTTP_201_CREATED if created else status.HTTP_200_OK
    return membership


@router.patch(
    "/tenants/{tenant}/members/{member_id}",
    response_model=MemberResponse,
)
async def update_member(
    member_id: uuid.UUID,
    payload: MemberUpdate,
    session: SessionDep,
    access: MemberManage,
) -> Membership:
    try:
        return await _change_member_role(session, access, member_id, payload.role)
    except LastAdministratorError:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Tenant must keep at least one administrator",
        ) from None


@router.delete(
    "/tenants/{tenant}/members/{member_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
async def delete_member(
    member_id: uuid.UUID,
    session: SessionDep,
    access: MemberManage,
) -> Response:
    try:
        await _delete_member(session, access, member_id)
    except LastAdministratorError:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Tenant must keep at least one administrator",
        ) from None
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# --------------------------------------------------------------------------- #
# Scans
# --------------------------------------------------------------------------- #


def _finding_dict(finding: Finding) -> dict[str, Any]:
    return {
        "rule_id": finding.rule_id,
        "severity": finding.severity,
        "category": finding.category,
        "title": finding.title,
        "message": finding.message,
        "file": finding.file_path,
        "line": finding.line,
        "remediation": finding.remediation,
        "fingerprint": finding.fingerprint,
        "status": finding.status,
    }


def _sorted_finding_dicts(findings: list[Finding]) -> list[dict[str, Any]]:
    items = [_finding_dict(finding) for finding in findings]
    items.sort(key=lambda item: (item["file"], item["line"], item["rule_id"], item["fingerprint"]))
    return items


async def _scan_findings(session: AsyncSession, scan_job_id: uuid.UUID) -> list[Finding]:
    rows = await session.scalars(select(Finding).where(Finding.scan_job_id == scan_job_id))
    return list(rows)


async def _job_response(
    session: AsyncSession,
    job: ScanJob,
    repository_slug: str,
) -> ScanJobResponse:
    evidence = await session.scalar(select(Evidence).where(Evidence.scan_job_id == job.id))
    verified: bool | None = None
    decision: str | None = None
    evidence_id: uuid.UUID | None = None
    if evidence is not None:
        decision = evidence.decision
        evidence_id = evidence.id
        expected = _sorted_finding_dicts(await _scan_findings(session, job.id))
        verified = verify_scan_evidence(evidence.payload, expected_findings=expected).valid
    return ScanJobResponse(
        id=job.id,
        repository=repository_slug,
        commit_sha=job.commit_sha,
        status=job.status,
        attempts=job.attempts,
        error=job.error,
        decision=decision,
        evidence_id=evidence_id,
        evidence_verified=verified,
        created_at=job.created_at,
        updated_at=job.updated_at,
    )


@router.post(
    "/tenants/{tenant}/repositories/{repository}/scans",
    response_model=ScanJobResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
async def create_scan(
    payload: ScanCreate,
    repository: str,
    response: Response,
    session: SessionDep,
    settings: SettingsDep,
    access: ScanCreateAccess,
    metrics: MetricsDep,
    idempotency_key: Annotated[str | None, Header(alias="Idempotency-Key")] = None,
) -> ScanJobResponse:
    repo = await resolve_repository(session, access, repository)
    default_key = f"{repo.slug}:{payload.commit_sha}"
    if payload.model is not None:
        model_digest = canonical_digest(payload.model.model_dump(exclude_none=True))
        default_key += f":model:{model_digest.removeprefix('sha256:')[:16]}"
    key = (idempotency_key or default_key).strip()
    if not key or len(key) > 255:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Idempotency-Key must be between 1 and 255 characters",
        )

    model_metadata = (
        payload.model.model_dump(exclude_none=True) if payload.model is not None else None
    )
    result = await enqueue_scan(
        session,
        tenant_id=access.tenant.id,
        repository_id=repo.id,
        commit_sha=payload.commit_sha,
        idempotency_key=key,
        max_attempts=settings.worker_max_attempts,
        model_metadata=model_metadata,
    )
    response.status_code = status.HTTP_201_CREATED if result.created else status.HTTP_200_OK
    metrics.scan_submissions.labels(
        tenant=access.tenant.slug,
        result="created" if result.created else "duplicate",
    ).inc()
    return await _job_response(session, result.job, repo.slug)


@router.get("/tenants/{tenant}/scans", response_model=Page[ScanJobResponse])
async def list_scans(
    session: SessionDep,
    access: ScanRead,
    repository: str | None = Query(default=None, max_length=120),
    limit: int = Query(default=DEFAULT_PAGE_LIMIT, ge=1, le=MAX_PAGE_LIMIT),
    offset: int = Query(default=0, ge=0),
) -> Page[ScanJobResponse]:
    conditions = [ScanJob.tenant_id == access.tenant.id]
    if repository is not None:
        repo = await resolve_repository(session, access, repository)
        conditions.append(ScanJob.repository_id == repo.id)

    total = await session.scalar(select(func.count()).select_from(ScanJob).where(*conditions))
    jobs = list(
        await session.scalars(
            select(ScanJob)
            .where(*conditions)
            .order_by(ScanJob.created_at.desc(), ScanJob.id)
            .limit(limit)
            .offset(offset)
        )
    )
    slug_by_repository = await _repository_slugs(session, access)
    items = [
        await _job_response(
            session,
            job,
            slug_by_repository.get(job.repository_id, "<unknown>"),
        )
        for job in jobs
    ]
    return Page.build(items, total=int(total or 0), limit=limit, offset=offset)


@router.get("/tenants/{tenant}/scans/{job_id}", response_model=ScanJobResponse)
async def get_scan(
    job_id: uuid.UUID,
    session: SessionDep,
    access: ScanRead,
) -> ScanJobResponse:
    job = await session.scalar(
        select(ScanJob).where(
            ScanJob.id == job_id,
            ScanJob.tenant_id == access.tenant.id,
        )
    )
    if job is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")
    slug_by_repository = await _repository_slugs(session, access)
    return await _job_response(
        session,
        job,
        slug_by_repository.get(job.repository_id, "<unknown>"),
    )


@router.post(
    "/tenants/{tenant}/scans/{job_id}/cancel",
    response_model=ScanJobResponse,
)
async def cancel_scan(
    job_id: uuid.UUID,
    session: SessionDep,
    access: ScanCreateAccess,
    metrics: MetricsDep,
) -> ScanJobResponse:
    """Cancel a queued scan or request cancellation of a running scan."""
    job = await session.scalar(
        select(ScanJob)
        .where(
            ScanJob.id == job_id,
            ScanJob.tenant_id == access.tenant.id,
        )
        .with_for_update()
    )
    if job is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")
    try:
        result = await cancel_scan_job(
            session,
            job,
            requested_by=access.subject,
        )
    except CancellationError as exc:
        metrics.scan_cancellations.labels(
            tenant=access.tenant.slug,
            result="rejected",
        ).inc()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc

    metrics.scan_cancellations.labels(
        tenant=access.tenant.slug,
        result="immediate" if result.immediate else "requested",
    ).inc()
    slugs = await _repository_slugs(session, access)
    return await _job_response(
        session,
        result.job,
        slugs.get(result.job.repository_id, "<unknown>"),
    )


async def _repository_slugs(session: AsyncSession, access: TenantAccess) -> dict[uuid.UUID, str]:
    rows = await session.scalars(select(Repository).where(Repository.tenant_id == access.tenant.id))
    return {repository.id: repository.slug for repository in rows}


# --------------------------------------------------------------------------- #
# Findings
# --------------------------------------------------------------------------- #


def _finding_response(
    finding: Finding,
    *,
    repository: str,
    commit_sha: str,
    receipt_id: uuid.UUID | None,
) -> FindingResponse:
    return FindingResponse(
        id=finding.id,
        repository=repository,
        rule_id=finding.rule_id,
        severity=finding.severity,
        category=finding.category,
        title=finding.title,
        message=finding.message,
        file=finding.file_path,
        line=finding.line,
        remediation=finding.remediation,
        fingerprint=finding.fingerprint,
        status=finding.status,
        remediation_status=finding.remediation_status,
        scan_job_id=finding.scan_job_id,
        commit_sha=commit_sha,
        receipt_id=receipt_id,
        created_at=finding.created_at,
    )


def _finding_rows_statement(tenant_id: uuid.UUID) -> Any:
    return (
        select(Finding, ScanJob.commit_sha, Evidence.id, Repository.slug)
        .join(ScanJob, Finding.scan_job_id == ScanJob.id)
        .join(Repository, Finding.repository_id == Repository.id)
        .outerjoin(Evidence, Evidence.scan_job_id == ScanJob.id)
        .where(Finding.tenant_id == tenant_id)
    )


@router.get("/tenants/{tenant}/findings", response_model=Page[FindingResponse])
async def list_findings(
    session: SessionDep,
    access: FindingRead,
    repository: str | None = Query(default=None, max_length=120),
    severity: str | None = Query(default=None, max_length=20),
    finding_status: str | None = Query(default=None, alias="status", max_length=20),
    remediation_status: str | None = Query(default=None, max_length=20),
    scan_job_id: Annotated[uuid.UUID | None, Query()] = None,
    limit: int = Query(default=DEFAULT_PAGE_LIMIT, ge=1, le=MAX_PAGE_LIMIT),
    offset: int = Query(default=0, ge=0),
) -> Page[FindingResponse]:
    filters: list[Any] = []
    if scan_job_id is not None:
        filters.append(Finding.scan_job_id == scan_job_id)
    if repository is not None:
        repo = await resolve_repository(session, access, repository)
        filters.append(Finding.repository_id == repo.id)
    if severity is not None:
        filters.append(Finding.severity == severity.upper())
    if finding_status is not None:
        filters.append(Finding.status == finding_status)
    if remediation_status is not None:
        filters.append(Finding.remediation_status == remediation_status)

    total = await session.scalar(
        select(func.count())
        .select_from(Finding)
        .where(Finding.tenant_id == access.tenant.id, *filters)
    )
    rows = await session.execute(
        _finding_rows_statement(access.tenant.id)
        .where(*filters)
        .order_by(Finding.created_at.desc(), Finding.id)
        .limit(limit)
        .offset(offset)
    )
    items = [
        _finding_response(
            finding,
            repository=slug,
            commit_sha=commit_sha,
            receipt_id=receipt_id,
        )
        for finding, commit_sha, receipt_id, slug in rows
    ]
    return Page.build(items, total=int(total or 0), limit=limit, offset=offset)


@router.get(
    "/tenants/{tenant}/findings/{finding_id}",
    response_model=FindingResponse,
)
async def get_finding(
    finding_id: uuid.UUID,
    session: SessionDep,
    access: FindingRead,
) -> FindingResponse:
    row = (
        await session.execute(
            _finding_rows_statement(access.tenant.id).where(Finding.id == finding_id)
        )
    ).one_or_none()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found")
    finding, commit_sha, receipt_id, slug = row
    return _finding_response(
        finding,
        repository=slug,
        commit_sha=commit_sha,
        receipt_id=receipt_id,
    )


@router.patch(
    "/tenants/{tenant}/findings/{finding_id}",
    response_model=FindingResponse,
)
async def update_finding(
    finding_id: uuid.UUID,
    payload: FindingUpdate,
    session: SessionDep,
    access: FindingUpdateAccess,
) -> FindingResponse:
    row = (
        await session.execute(
            _finding_rows_statement(access.tenant.id).where(Finding.id == finding_id)
        )
    ).one_or_none()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found")

    finding, commit_sha, receipt_id, slug = row
    previous_status = finding.remediation_status
    finding.remediation_status = payload.remediation_status
    detail: dict[str, Any] = {
        "rule_id": finding.rule_id,
        "remediation_status": payload.remediation_status,
        "previous_status": previous_status,
    }
    if payload.note:
        detail["note"] = payload.note
    await record_audit(
        session,
        actor=access.subject,
        action="finding.triaged",
        resource_type="finding",
        resource_id=str(finding.id),
        tenant_id=access.tenant.id,
        detail=detail,
    )
    await session.commit()
    return _finding_response(
        finding,
        repository=slug,
        commit_sha=commit_sha,
        receipt_id=receipt_id,
    )


# --------------------------------------------------------------------------- #
# Overrides
# --------------------------------------------------------------------------- #


def _override_response(
    override: Override,
    slug_by_repository: dict[uuid.UUID, str],
) -> OverrideResponse:
    return OverrideResponse(
        id=override.id,
        repository=(
            slug_by_repository.get(override.repository_id)
            if override.repository_id is not None
            else None
        ),
        rule_id=override.rule_id,
        file_pattern=override.file_pattern,
        owner=override.owner,
        reason=override.reason,
        ticket=override.ticket,
        expires_at=override.expires_at,
        created_by=override.created_by,
        created_at=override.created_at,
        revoked_at=override.revoked_at,
    )


@router.get("/tenants/{tenant}/overrides", response_model=Page[OverrideResponse])
async def list_overrides(
    session: SessionDep,
    access: OverrideRead,
    limit: int = Query(default=DEFAULT_PAGE_LIMIT, ge=1, le=MAX_PAGE_LIMIT),
    offset: int = Query(default=0, ge=0),
) -> Page[OverrideResponse]:
    condition = Override.tenant_id == access.tenant.id
    total = await session.scalar(select(func.count()).select_from(Override).where(condition))
    rows = await session.scalars(
        select(Override)
        .where(condition)
        .order_by(Override.expires_at, Override.id)
        .limit(limit)
        .offset(offset)
    )
    slugs = await _repository_slugs(session, access)
    items = [_override_response(override, slugs) for override in rows]
    return Page.build(items, total=int(total or 0), limit=limit, offset=offset)


@router.post(
    "/tenants/{tenant}/overrides",
    response_model=OverrideResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_override(
    payload: OverrideCreate,
    session: SessionDep,
    access: OverrideManage,
) -> OverrideResponse:
    repository_id: uuid.UUID | None = None
    if payload.repository is not None:
        repo = await resolve_repository(session, access, payload.repository)
        repository_id = repo.id

    override = Override(
        tenant_id=access.tenant.id,
        repository_id=repository_id,
        rule_id=payload.rule_id,
        file_pattern=payload.file_pattern,
        owner=payload.owner,
        reason=payload.reason,
        ticket=payload.ticket,
        expires_at=payload.expires_at,
        created_by=access.subject,
    )
    session.add(override)
    await session.flush()
    await record_audit(
        session,
        actor=access.subject,
        action="override.created",
        resource_type="override",
        resource_id=str(override.id),
        tenant_id=access.tenant.id,
        detail={
            "rule_id": override.rule_id,
            "ticket": override.ticket,
            "repository": payload.repository,
        },
    )
    await session.commit()
    await session.refresh(override)
    slugs = await _repository_slugs(session, access)
    return _override_response(override, slugs)


@router.post(
    "/tenants/{tenant}/overrides/{override_id}/revoke",
    response_model=OverrideResponse,
)
async def revoke_override(
    override_id: uuid.UUID,
    session: SessionDep,
    access: OverrideManage,
) -> OverrideResponse:
    override = await session.scalar(
        select(Override).where(
            Override.id == override_id,
            Override.tenant_id == access.tenant.id,
        )
    )
    if override is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Override not found")
    if override.revoked_at is None:
        override.revoked_at = utcnow()
        await record_audit(
            session,
            actor=access.subject,
            action="override.revoked",
            resource_type="override",
            resource_id=str(override.id),
            tenant_id=access.tenant.id,
            detail={"rule_id": override.rule_id, "ticket": override.ticket},
        )
        await session.commit()
    slugs = await _repository_slugs(session, access)
    return _override_response(override, slugs)


# --------------------------------------------------------------------------- #
# Evidence / receipts
# --------------------------------------------------------------------------- #


async def _evidence_for_job(
    session: AsyncSession, tenant_id: uuid.UUID, job_id: uuid.UUID
) -> Evidence:
    evidence = await session.scalar(
        select(Evidence).where(
            Evidence.tenant_id == tenant_id,
            Evidence.scan_job_id == job_id,
        )
    )
    if evidence is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Evidence not found")
    return evidence


@router.get("/tenants/{tenant}/receipts/{job_id}", response_model=dict[str, Any])
async def get_receipt(
    job_id: uuid.UUID,
    session: SessionDep,
    access: ReceiptRead,
) -> dict[str, Any]:
    evidence = await _evidence_for_job(session, access.tenant.id, job_id)
    return dict(evidence.payload)


@router.get(
    "/tenants/{tenant}/receipts/{job_id}/verify",
    response_model=VerifyResponse,
)
async def verify_receipt(
    job_id: uuid.UUID,
    session: SessionDep,
    access: ReceiptRead,
    metrics: MetricsDep,
) -> VerifyResponse:
    evidence = await _evidence_for_job(session, access.tenant.id, job_id)
    expected = _sorted_finding_dicts(await _scan_findings(session, job_id))
    result = verify_scan_evidence(evidence.payload, expected_findings=expected)
    metrics.evidence_verifications.labels(
        source="api",
        valid=str(result.valid).lower(),
    ).inc()
    return VerifyResponse(valid=result.valid, decision=result.decision, errors=result.errors)


# --------------------------------------------------------------------------- #
# Artifacts (SARIF and SBOM blobs)
# --------------------------------------------------------------------------- #


def _artifact_url(tenant_slug: str, artifact_id: uuid.UUID) -> str:
    return f"/api/v1/tenants/{tenant_slug}/artifacts/{artifact_id}"


def _artifact_response(
    artifact: Artifact,
    *,
    tenant_slug: str,
    repository_slug: str,
) -> ArtifactResponse:
    return ArtifactResponse(
        id=artifact.id,
        scan_job_id=artifact.scan_job_id,
        repository=repository_slug,
        commit_sha=artifact.commit_sha,
        kind=artifact.kind,
        media_type=artifact.media_type,
        digest=artifact.digest,
        size_bytes=artifact.size_bytes,
        created_at=artifact.created_at,
        download_url=_artifact_url(tenant_slug, artifact.id),
    )


async def _scan_for_tenant(
    session: AsyncSession,
    access: TenantAccess,
    job_id: uuid.UUID,
) -> tuple[ScanJob, str]:
    job = await session.scalar(
        select(ScanJob).where(
            ScanJob.id == job_id,
            ScanJob.tenant_id == access.tenant.id,
        )
    )
    if job is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")
    slugs = await _repository_slugs(session, access)
    return job, slugs.get(job.repository_id, "<unknown>")


@router.get(
    "/tenants/{tenant}/scans/{job_id}/artifacts",
    response_model=Page[ArtifactResponse],
)
async def list_artifacts(
    job_id: uuid.UUID,
    session: SessionDep,
    access: ReceiptRead,
    limit: int = Query(default=DEFAULT_PAGE_LIMIT, ge=1, le=MAX_PAGE_LIMIT),
    offset: int = Query(default=0, ge=0),
) -> Page[ArtifactResponse]:
    job, repository_slug = await _scan_for_tenant(session, access, job_id)
    condition = (Artifact.tenant_id == access.tenant.id, Artifact.scan_job_id == job.id)
    total = await session.scalar(select(func.count()).select_from(Artifact).where(*condition))
    rows = await session.scalars(
        select(Artifact)
        .where(*condition)
        .order_by(Artifact.kind, Artifact.id)
        .limit(limit)
        .offset(offset)
    )
    items = [
        _artifact_response(
            artifact,
            tenant_slug=access.tenant.slug,
            repository_slug=repository_slug,
        )
        for artifact in rows
    ]
    return Page.build(items, total=int(total or 0), limit=limit, offset=offset)


@router.get("/tenants/{tenant}/artifacts/{artifact_id}", response_class=Response)
async def download_artifact(
    artifact_id: uuid.UUID,
    session: SessionDep,
    store: ArtifactStoreDep,
    access: ReceiptRead,
    metrics: MetricsDep,
) -> Response:
    artifact = await session.scalar(
        select(Artifact).where(
            Artifact.id == artifact_id,
            Artifact.tenant_id == access.tenant.id,
        )
    )
    if artifact is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Artifact not found")
    try:
        content = await store.get(artifact.storage_key)
    except ArtifactNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Artifact content is missing from storage",
        ) from exc
    if digest_bytes(content) != artifact.digest:
        metrics.artifact_digest_mismatches.inc()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Artifact content failed digest verification",
        )
    headers = {
        "Content-Disposition": (
            f'attachment; filename="{artifact.kind}-{artifact.scan_job_id}.json"'
        ),
        "ETag": f'"{artifact.digest.removeprefix("sha256:")}"',
        "X-Content-Digest": artifact.digest,
        "Cache-Control": "private, no-store",
    }
    return Response(content=content, media_type=artifact.media_type, headers=headers)


@router.post(
    "/tenants/{tenant}/scans/{job_id}/artifacts",
    response_model=ArtifactResponse,
    status_code=status.HTTP_201_CREATED,
)
async def upload_artifact(
    job_id: uuid.UUID,
    request: Request,
    session: SessionDep,
    settings: SettingsDep,
    store: ArtifactStoreDep,
    access: ScanCreateAccess,
    metrics: MetricsDep,
    kind: Annotated[str, Query(pattern=r"^sbom$")] = "sbom",
) -> ArtifactResponse:
    """Attach an SBOM produced by a build job to a scan.

    SARIF is written by the worker. Build pipelines upload SBOMs here so the
    blob is retained alongside the scan without putting it in PostgreSQL.
    """
    job, repository_slug = await _scan_for_tenant(session, access, job_id)
    existing = await session.scalar(
        select(Artifact).where(
            Artifact.scan_job_id == job.id,
            Artifact.kind == kind,
        )
    )
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"A {kind} artifact already exists for this scan",
        )

    declared_length = request.headers.get("content-length")
    if declared_length is not None:
        try:
            if int(declared_length) > settings.max_artifact_bytes:
                raise HTTPException(
                    status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                    detail="Artifact exceeds the configured size limit",
                )
        except ValueError:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid Content-Length header",
            ) from None

    content_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if content_type not in {"application/json", "application/sbom+json"}:
        raise HTTPException(
            status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            detail="SBOM uploads must use application/json",
        )

    content = await request.body()
    if len(content) > settings.max_artifact_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail="Artifact exceeds the configured size limit",
        )
    if not content:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Artifact body must not be empty",
        )
    try:
        parsed = json.loads(content)
    except (ValueError, UnicodeDecodeError) as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="SBOM must be valid JSON",
        ) from exc
    if not isinstance(parsed, dict):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="SBOM must be a JSON object",
        )

    digest = digest_bytes(content)
    storage_key = artifact_storage_key(
        tenant_id=job.tenant_id,
        repository_id=job.repository_id,
        scan_job_id=job.id,
        kind=kind,
        digest=digest,
    )
    await store.put(storage_key, content, media_type="application/json")

    artifact = Artifact(
        tenant_id=job.tenant_id,
        repository_id=job.repository_id,
        scan_job_id=job.id,
        commit_sha=job.commit_sha,
        kind=kind,
        media_type="application/json",
        digest=digest,
        size_bytes=len(content),
        storage_backend=settings.artifact_backend,
        storage_key=storage_key,
    )
    session.add(artifact)
    try:
        await session.commit()
    except IntegrityError:
        await session.rollback()
        await store.delete(storage_key)
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"A {kind} artifact already exists for this scan",
        ) from None
    await session.refresh(artifact)
    metrics.artifacts_stored.labels(kind=kind, backend=settings.artifact_backend).inc()
    metrics.artifact_bytes.labels(kind=kind, backend=settings.artifact_backend).inc(len(content))
    return _artifact_response(
        artifact,
        tenant_slug=access.tenant.slug,
        repository_slug=repository_slug,
    )


# --------------------------------------------------------------------------- #
# Forwarded Kyverno policy reports
# --------------------------------------------------------------------------- #

_POLICY_RESULT_KEYS = ("pass", "fail", "warn", "error", "skip")
_POLICY_VIOLATION_ORDER = {"error": 0, "fail": 1, "warn": 2}


def _policy_report_key(kind: str, namespace: str | None, name: str) -> str:
    if kind == "ClusterPolicyReport":
        return f"ClusterPolicyReport/{name}"
    return f"PolicyReport/{namespace}/{name}"


def _policy_report_digest(payload: dict[str, Any]) -> str:
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return digest_bytes(canonical.encode("utf-8"))


def _normalize_policy_report(item: PolicyReportInput) -> dict[str, Any]:
    results: list[dict[str, Any]] = [
        {
            "policy": result.policy,
            "rule": result.rule,
            "result": result.result,
            "severity": result.severity,
            "message": result.message,
        }
        for result in item.results
    ]
    counts: dict[str, int] = dict.fromkeys(_POLICY_RESULT_KEYS, 0)
    for result in results:
        counts[str(result["result"])] += 1
    scope = item.scope
    scope_payload = {
        "api_version": scope.api_version if scope is not None else None,
        "kind": scope.kind if scope is not None else None,
        "name": scope.name if scope is not None else None,
        "namespace": scope.namespace if scope is not None else None,
    }
    digest_payload = {
        "api_version": item.api_version,
        "kind": item.kind,
        "namespace": item.namespace,
        "name": item.name,
        "scope": scope_payload,
        "results": results,
    }
    return {
        "report_key": _policy_report_key(item.kind, item.namespace, item.name),
        "api_version": item.api_version,
        "kind": item.kind,
        "namespace": item.namespace,
        "name": item.name,
        "scope_api_version": scope_payload["api_version"],
        "scope_kind": scope_payload["kind"],
        "scope_name": scope_payload["name"],
        "scope_namespace": scope_payload["namespace"],
        "pass_count": counts["pass"],
        "fail_count": counts["fail"],
        "warn_count": counts["warn"],
        "error_count": counts["error"],
        "skip_count": counts["skip"],
        "result_count": len(results),
        "results": results,
        "report_digest": _policy_report_digest(digest_payload),
    }


def _apply_policy_report(
    row: PolicyReport,
    normalized: dict[str, Any],
    *,
    received_by: str,
    now: datetime,
) -> None:
    row.report_key = normalized["report_key"]
    row.api_version = normalized["api_version"]
    row.kind = normalized["kind"]
    row.namespace = normalized["namespace"]
    row.name = normalized["name"]
    row.scope_api_version = normalized["scope_api_version"]
    row.scope_kind = normalized["scope_kind"]
    row.scope_name = normalized["scope_name"]
    row.scope_namespace = normalized["scope_namespace"]
    row.pass_count = normalized["pass_count"]
    row.fail_count = normalized["fail_count"]
    row.warn_count = normalized["warn_count"]
    row.error_count = normalized["error_count"]
    row.skip_count = normalized["skip_count"]
    row.result_count = normalized["result_count"]
    row.results = normalized["results"]
    row.report_digest = normalized["report_digest"]
    row.received_by = received_by
    row.received_at = now


def _policy_report_summary(report: PolicyReport) -> PolicyReportSummaryResponse:
    return PolicyReportSummaryResponse(
        id=report.id,
        api_version=report.api_version,
        kind=report.kind,
        namespace=report.namespace,
        name=report.name,
        scope=PolicyReportScopeResponse(
            api_version=report.scope_api_version,
            kind=report.scope_kind,
            name=report.scope_name,
            namespace=report.scope_namespace,
        ),
        counts=PolicyReportCounts(
            passed=report.pass_count,
            failed=report.fail_count,
            warned=report.warn_count,
            errored=report.error_count,
            skipped=report.skip_count,
            total=report.result_count,
        ),
        report_digest=report.report_digest,
        received_by=report.received_by,
        received_at=report.received_at,
        updated_at=report.updated_at,
    )


def _policy_report_detail(report: PolicyReport) -> PolicyReportResponse:
    summary = _policy_report_summary(report)
    return PolicyReportResponse(
        **summary.model_dump(),
        results=[
            PolicyReportResultResponse.model_validate(result)
            for result in report.results
            if isinstance(result, dict)
        ],
    )


@router.post(
    "/tenants/{tenant}/policy-reports/ingest",
    response_model=PolicyReportIngestResponse,
)
async def ingest_policy_reports(
    payload: PolicyReportIngestRequest,
    session: SessionDep,
    access: PolicyReportWrite,
) -> PolicyReportIngestResponse:
    """Create or update forwarded Kyverno reports for a tenant.

    Reports are matched by report key (kind, namespace, and name). Re-sending
    the same sanitized content is an idempotent no-op; changed content replaces
    the stored snapshot and its canonical digest.
    """
    now = utcnow()
    outcomes: list[tuple[PolicyReport, Literal["created", "updated", "unchanged"]]] = []
    created = updated = unchanged = 0
    try:
        for item in payload.reports:
            normalized = _normalize_policy_report(item)
            existing = await session.scalar(
                select(PolicyReport).where(
                    PolicyReport.tenant_id == access.tenant.id,
                    PolicyReport.report_key == normalized["report_key"],
                )
            )
            outcome: Literal["created", "updated", "unchanged"]
            if existing is None:
                row = PolicyReport(tenant_id=access.tenant.id, created_at=now, updated_at=now)
                _apply_policy_report(row, normalized, received_by=access.subject, now=now)
                session.add(row)
                await session.flush()
                outcome = "created"
                created += 1
            elif existing.report_digest == normalized["report_digest"]:
                row = existing
                outcome = "unchanged"
                unchanged += 1
            else:
                _apply_policy_report(existing, normalized, received_by=access.subject, now=now)
                existing.updated_at = now
                await session.flush()
                row = existing
                outcome = "updated"
                updated += 1
            outcomes.append((row, outcome))
        await session.commit()
    except IntegrityError:
        await session.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Policy report changed concurrently; retry the forward",
        ) from None

    for row, _ in outcomes:
        await session.refresh(row)
    return PolicyReportIngestResponse(
        received=len(payload.reports),
        created=created,
        updated=updated,
        unchanged=unchanged,
        reports=[
            PolicyReportIngestResult(report=_policy_report_summary(row), outcome=outcome)
            for row, outcome in outcomes
        ],
    )


@router.get(
    "/tenants/{tenant}/policy-reports",
    response_model=Page[PolicyReportSummaryResponse],
)
async def list_policy_reports(
    session: SessionDep,
    access: PolicyReportRead,
    kind: str | None = Query(default=None, pattern=r"^(?:PolicyReport|ClusterPolicyReport)$"),
    namespace: str | None = Query(default=None, max_length=63),
    limit: int = Query(default=DEFAULT_PAGE_LIMIT, ge=1, le=MAX_PAGE_LIMIT),
    offset: int = Query(default=0, ge=0),
) -> Page[PolicyReportSummaryResponse]:
    conditions: list[Any] = [PolicyReport.tenant_id == access.tenant.id]
    if kind is not None:
        conditions.append(PolicyReport.kind == kind)
    if namespace is not None:
        conditions.append(PolicyReport.namespace == namespace)
    total = await session.scalar(select(func.count()).select_from(PolicyReport).where(*conditions))
    rows = await session.scalars(
        select(PolicyReport)
        .where(*conditions)
        .order_by(PolicyReport.kind, PolicyReport.namespace, PolicyReport.name, PolicyReport.id)
        .limit(limit)
        .offset(offset)
    )
    items = [_policy_report_summary(report) for report in rows]
    return Page.build(items, total=int(total or 0), limit=limit, offset=offset)


@router.get(
    "/tenants/{tenant}/policy-reports/{report_id}",
    response_model=PolicyReportResponse,
)
async def get_policy_report(
    report_id: uuid.UUID,
    session: SessionDep,
    access: PolicyReportRead,
) -> PolicyReportResponse:
    report = await session.scalar(
        select(PolicyReport).where(
            PolicyReport.id == report_id,
            PolicyReport.tenant_id == access.tenant.id,
        )
    )
    if report is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Policy report not found")
    return _policy_report_detail(report)


def _build_policy_report_dashboard(reports: list[PolicyReport]) -> PolicyReportDashboard:
    violations: list[PolicyReportViolation] = []
    namespace_stats: dict[str | None, dict[str, int]] = {}
    failed_checks = warned_checks = errored_checks = 0
    failing_reports = error_reports = compliant_reports = 0
    for report in reports:
        if report.fail_count > 0:
            failing_reports += 1
        if report.error_count > 0:
            error_reports += 1
        if report.fail_count == 0 and report.error_count == 0 and report.warn_count == 0:
            compliant_reports += 1
        failed_checks += report.fail_count
        warned_checks += report.warn_count
        errored_checks += report.error_count
        stats = namespace_stats.setdefault(
            report.namespace,
            {
                "reports": 0,
                "failing_reports": 0,
                "failed_checks": 0,
                "warned_checks": 0,
                "errored_checks": 0,
            },
        )
        stats["reports"] += 1
        if report.fail_count > 0 or report.error_count > 0:
            stats["failing_reports"] += 1
        stats["failed_checks"] += report.fail_count
        stats["warned_checks"] += report.warn_count
        stats["errored_checks"] += report.error_count
        for raw in report.results:
            if not isinstance(raw, dict):
                continue
            result = raw.get("result")
            if result not in _POLICY_VIOLATION_ORDER:
                continue
            raw_severity = raw.get("severity")
            violations.append(
                PolicyReportViolation(
                    report=report.name,
                    namespace=report.namespace,
                    policy=str(raw.get("policy", "")),
                    rule=str(raw.get("rule", "")),
                    result=str(result),
                    severity=raw_severity if isinstance(raw_severity, str) else None,
                    message=str(raw.get("message", "")),
                    scope_kind=report.scope_kind,
                    scope_name=report.scope_name,
                    scope_namespace=report.scope_namespace,
                )
            )
    violations.sort(
        key=lambda item: (
            _POLICY_VIOLATION_ORDER[item.result],
            item.namespace or "",
            item.report,
            item.policy,
            item.rule,
            item.message,
        )
    )
    namespaces = [
        PolicyReportNamespaceSummary(namespace=namespace, **stats)
        for namespace, stats in sorted(
            namespace_stats.items(),
            key=lambda item: (item[0] is not None, item[0] or ""),
        )
    ]
    return PolicyReportDashboard(
        total_reports=len(reports),
        compliant_reports=compliant_reports,
        failing_reports=failing_reports,
        error_reports=error_reports,
        failed_checks=failed_checks,
        warned_checks=warned_checks,
        errored_checks=errored_checks,
        violations=violations[:20],
        namespaces=namespaces,
    )


# --------------------------------------------------------------------------- #
# Dashboard
# --------------------------------------------------------------------------- #


async def _build_dashboard(
    session: AsyncSession,
    access: TenantAccess,
) -> DashboardResponse:
    tenant_id = access.tenant.id
    repositories = list(
        await session.scalars(
            select(Repository).where(Repository.tenant_id == tenant_id).order_by(Repository.slug)
        )
    )
    findings = list(await session.scalars(select(Finding).where(Finding.tenant_id == tenant_id)))
    jobs = list(
        await session.scalars(
            select(ScanJob)
            .where(ScanJob.tenant_id == tenant_id)
            .order_by(ScanJob.created_at.desc(), ScanJob.id)
        )
    )
    evidence_rows = list(
        await session.scalars(select(Evidence).where(Evidence.tenant_id == tenant_id))
    )
    policy_reports = list(
        await session.scalars(select(PolicyReport).where(PolicyReport.tenant_id == tenant_id))
    )

    findings_by_job: dict[uuid.UUID, list[Finding]] = defaultdict(list)
    for finding in findings:
        findings_by_job[finding.scan_job_id].append(finding)

    job_by_id = {job.id: job for job in jobs}
    latest_job_by_repo: dict[uuid.UUID, ScanJob] = {}
    for job in jobs:
        latest_job_by_repo.setdefault(job.repository_id, job)

    evidence_by_job = {evidence.scan_job_id: evidence for evidence in evidence_rows}
    verified = 0
    invalid = 0
    for evidence in evidence_rows:
        expected = _sorted_finding_dicts(findings_by_job.get(evidence.scan_job_id, []))
        if verify_scan_evidence(evidence.payload, expected_findings=expected).valid:
            verified += 1
        else:
            invalid += 1

    llm_invocations = 0
    model_counts: dict[tuple[str, str | None, str | None], int] = defaultdict(int)
    for evidence in evidence_rows:
        model = evidence.payload.get("model")
        if not isinstance(model, dict):
            continue
        name = str(model.get("name") or "unknown")
        raw_digest = model.get("digest")
        digest = raw_digest if isinstance(raw_digest, str) else None
        raw_policy = model.get("policy_version")
        policy_version = raw_policy if isinstance(raw_policy, str) else None
        model_counts[(name, digest, policy_version)] += 1
        if name != "not-invoked":
            llm_invocations += 1
    models = [
        ModelUsage(name=name, digest=digest, policy_version=policy_version, scans=count)
        for (name, digest, policy_version), count in sorted(
            model_counts.items(),
            key=lambda item: tuple("" if part is None else part for part in item[0]),
        )
    ]
    invoked_models = {key for key in model_counts if key[0] != "not-invoked"}
    model_drift = len(invoked_models) > 1

    repository_risks: list[RepositoryRisk] = []
    blocking: list[BlockingFinding] = []
    for repository in repositories:
        latest = latest_job_by_repo.get(repository.id)
        # Risk reflects the latest scan; earlier scans are history.
        repo_findings = (
            [
                finding
                for finding in findings
                if finding.repository_id == repository.id and finding.scan_job_id == latest.id
            ]
            if latest is not None
            else []
        )
        active = [finding for finding in repo_findings if finding.status != "suppressed"]
        repo_blocking = [finding for finding in active if finding.severity in {"CRITICAL", "HIGH"}]
        latest_evidence = evidence_by_job.get(latest.id) if latest is not None else None
        repo_verified: bool | None = None
        if latest_evidence is not None:
            repo_verified = verify_scan_evidence(
                latest_evidence.payload,
                expected_findings=_sorted_finding_dicts(
                    findings_by_job.get(latest_evidence.scan_job_id, [])
                ),
            ).valid
        repository_risks.append(
            RepositoryRisk(
                repository=repository.slug,
                total_findings=len(active),
                blocking_findings=len(repo_blocking),
                suppressed_findings=len(repo_findings) - len(active),
                last_scan_commit=latest.commit_sha if latest is not None else None,
                last_scan_decision=(
                    latest_evidence.decision if latest_evidence is not None else None
                ),
                evidence_verified=repo_verified,
            )
        )
        for finding in repo_blocking:
            finding_job = job_by_id.get(finding.scan_job_id)
            finding_evidence = evidence_by_job.get(finding.scan_job_id)
            blocking.append(
                BlockingFinding(
                    id=finding.id,
                    repository=repository.slug,
                    rule_id=finding.rule_id,
                    severity=finding.severity,
                    title=finding.title,
                    file=finding.file_path,
                    line=finding.line,
                    commit_sha=finding_job.commit_sha if finding_job is not None else "",
                    receipt_id=finding_evidence.id if finding_evidence is not None else None,
                    remediation_status=finding.remediation_status,
                )
            )

    blocking.sort(key=lambda item: (item.severity != "CRITICAL", item.repository, item.file))
    now = utcnow()
    expiring = list(
        await session.scalars(
            select(Override)
            .where(
                Override.tenant_id == tenant_id,
                Override.revoked_at.is_(None),
                Override.expires_at > now,
                Override.expires_at <= now + timedelta(days=7),
            )
            .order_by(Override.expires_at)
            .limit(20)
        )
    )
    slugs = {repository.id: repository.slug for repository in repositories}
    return DashboardResponse(
        tenant=access.tenant.slug,
        generated_at=now,
        repositories=repository_risks,
        blocking_findings=blocking[:20],
        expiring_overrides=[
            ExpiringOverride(
                id=override.id,
                repository=(
                    slugs.get(override.repository_id)
                    if override.repository_id is not None
                    else None
                ),
                rule_id=override.rule_id,
                owner=override.owner,
                expires_at=override.expires_at,
            )
            for override in expiring
        ],
        llm_invocations=llm_invocations,
        models=models,
        model_drift=model_drift,
        evidence=EvidenceSummary(verified=verified, invalid=invalid),
        policy_reports=_build_policy_report_dashboard(policy_reports),
    )


@router.get("/tenants/{tenant}/audit", response_model=Page[AuditEventResponse])
async def list_audit_events(
    session: SessionDep,
    access: DashboardRead,
    action: str | None = Query(default=None, max_length=64, pattern=r"^[a-z0-9._]+$"),
    limit: int = Query(default=DEFAULT_PAGE_LIMIT, ge=1, le=MAX_PAGE_LIMIT),
    offset: int = Query(default=0, ge=0),
) -> Page[AuditEventResponse]:
    """Return tenant mutations plus sign-in events for current members."""
    member_subjects = select(Membership.subject).where(Membership.tenant_id == access.tenant.id)
    condition = or_(
        AuditEvent.tenant_id == access.tenant.id,
        and_(
            AuditEvent.tenant_id.is_(None),
            AuditEvent.action.like("auth.%"),
            AuditEvent.actor.in_(member_subjects),
        ),
    )
    if action is not None:
        condition = and_(condition, AuditEvent.action == action)
    total = await session.scalar(select(func.count()).select_from(AuditEvent).where(condition))
    rows = await session.scalars(
        select(AuditEvent)
        .where(condition)
        .order_by(AuditEvent.created_at.desc(), AuditEvent.id)
        .limit(limit)
        .offset(offset)
    )
    items = [
        AuditEventResponse(
            id=event.id,
            actor=event.actor,
            action=event.action,
            resource_type=event.resource_type,
            resource_id=event.resource_id,
            detail=dict(event.detail or {}),
            created_at=event.created_at,
        )
        for event in rows
    ]
    return Page.build(items, total=int(total or 0), limit=limit, offset=offset)


@router.get("/tenants/{tenant}/dashboard", response_model=DashboardResponse)
async def get_dashboard(
    session: SessionDep,
    access: DashboardRead,
) -> DashboardResponse:
    return await _build_dashboard(session, access)


# Browser-facing dashboard. Mounted at the application root by ``create_app``.
page_router = APIRouter()


@page_router.get("/dashboard/{tenant}", response_class=HTMLResponse, include_in_schema=False)
async def dashboard_page(
    tenant: str,
    request: Request,
    principal: DashboardPrincipalDep,
    session: SessionDep,
    settings: SettingsDep,
) -> HTMLResponse:
    access = await ensure_tenant_member(
        session,
        tenant_slug=tenant,
        subject=principal.subject,
        permission=Permission.DASHBOARD_READ,
    )
    data = await _build_dashboard(session, access)
    can_manage_members = Permission.MEMBER_MANAGE in access.permissions
    members: list[Membership] = []
    csrf_token = ""
    issue_csrf_cookie = False
    if can_manage_members:
        members = list(
            await session.scalars(
                select(Membership)
                .where(Membership.tenant_id == access.tenant.id)
                .order_by(Membership.subject)
            )
        )
        csrf_token, issue_csrf_cookie = csrf.issue_token(request, settings)

    response = templates.TemplateResponse(
        request=request,
        name="dashboard.html",
        context={
            "data": data,
            "role": access.role.value,
            "members": members,
            "can_manage_members": can_manage_members,
            "csrf_token": csrf_token,
            "error": request.query_params.get("error"),
        },
    )
    if issue_csrf_cookie:
        response.set_cookie(
            csrf.cookie_name(settings),
            csrf_token,
            max_age=csrf.COOKIE_MAX_AGE_SECONDS,
            httponly=True,
            secure=settings.session_cookie_secure,
            samesite="lax",
            path="/",
        )
    return response


def _dashboard_redirect(tenant: str, message: str | None = None) -> RedirectResponse:
    url = f"/dashboard/{tenant}"
    if message:
        url = f"{url}?{urlencode({'error': message})}"
    return RedirectResponse(url=url, status_code=status.HTTP_303_SEE_OTHER)


@page_router.post("/dashboard/{tenant}/members", include_in_schema=False)
async def dashboard_upsert_member(
    tenant: str,
    request: Request,
    principal: DashboardPrincipalDep,
    session: SessionDep,
    settings: SettingsDep,
) -> RedirectResponse:
    access = await ensure_tenant_member(
        session,
        tenant_slug=tenant,
        subject=principal.subject,
        permission=Permission.MEMBER_MANAGE,
    )
    body = await request.body()
    csrf.verify(request, body, settings)
    form = csrf.parse_form(body)
    subject = form.get("subject", "").strip()
    if not subject or len(subject) > 200:
        return _dashboard_redirect(tenant, "Enter a subject between 1 and 200 characters")
    try:
        role = Role(form.get("role", ""))
    except ValueError:
        return _dashboard_redirect(tenant, "Choose a valid role")
    try:
        await _upsert_membership(session, access, subject=subject, role=role)
    except LastAdministratorError:
        return _dashboard_redirect(tenant, "Tenant must keep at least one administrator")
    return _dashboard_redirect(tenant)


@page_router.post("/dashboard/{tenant}/members/{member_id}", include_in_schema=False)
async def dashboard_update_member(
    tenant: str,
    member_id: uuid.UUID,
    request: Request,
    principal: DashboardPrincipalDep,
    session: SessionDep,
    settings: SettingsDep,
) -> RedirectResponse:
    access = await ensure_tenant_member(
        session,
        tenant_slug=tenant,
        subject=principal.subject,
        permission=Permission.MEMBER_MANAGE,
    )
    body = await request.body()
    csrf.verify(request, body, settings)
    form = csrf.parse_form(body)
    action = form.get("action", "update")
    try:
        if action == "delete":
            await _delete_member(session, access, member_id)
        else:
            await _change_member_role(session, access, member_id, Role(form.get("role", "")))
    except LastAdministratorError:
        return _dashboard_redirect(tenant, "Tenant must keep at least one administrator")
    except ValueError:
        return _dashboard_redirect(tenant, "Choose a valid role")
    return _dashboard_redirect(tenant)


__all__ = ["page_router", "router"]
