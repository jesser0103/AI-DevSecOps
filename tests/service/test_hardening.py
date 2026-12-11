"""Step 7 hardening tests: rate limits, cancellation, and token revocation."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import jwt
import pytest
from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from security_py.api.app import create_app
from security_py.service.artifacts import create_artifact_store
from security_py.service.config import ConfigurationError, ServiceSettings
from security_py.service.models import Artifact, Evidence, Finding, ScanJob
from security_py.service.queue import cancel_scan_job, claim_job
from security_py.service.ratelimit import SlidingWindowRateLimiter
from security_py.workers import runner as runner_module
from tests.service.conftest import TEST_SECRET, ServiceContext


def _settings(tmp_path: Path, **overrides: object) -> ServiceSettings:
    values: dict[str, object] = {
        "database_url": f"sqlite+aiosqlite:///{(tmp_path / 'hardening.db').as_posix()}",
        "jwt_secret": TEST_SECRET,
        "scan_root": tmp_path,
        "artifact_root": tmp_path / "artifacts",
    }
    values.update(overrides)
    return ServiceSettings(**values)  # type: ignore[arg-type]


def test_sliding_window_limiter_reports_retry_after() -> None:
    limiter = SlidingWindowRateLimiter(limit=2, window_seconds=10)
    assert limiter.check("key", now=0).allowed
    assert limiter.check("key", now=1).allowed
    blocked = limiter.check("key", now=2)
    assert not blocked.allowed
    assert blocked.retry_after == 8
    assert limiter.check("key", now=11).allowed


async def test_http_rate_limit_returns_429(tmp_path: Path) -> None:
    settings = _settings(
        tmp_path,
        rate_limit_enabled=True,
        rate_limit_requests=2,
        rate_limit_window_seconds=60,
    )
    app = create_app(settings)
    headers = {"Authorization": "Bearer not-a-jwt"}
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            assert (await client.get("/metrics")).status_code == 404
            for _ in range(2):
                assert (await client.get("/api/v1/me", headers=headers)).status_code == 401
            third = await client.get("/api/v1/me", headers=headers)
            assert third.status_code == 429
            assert third.headers["retry-after"]
            assert third.json()["detail"] == "Rate limit exceeded"
            # Health and metrics endpoints stay exempt for probes and scrapers.
            assert (await client.get("/healthz")).status_code == 200


async def test_rate_limit_settings_validation(tmp_path: Path) -> None:
    with pytest.raises(ConfigurationError):
        _settings(tmp_path, rate_limit_requests=0).validate()
    with pytest.raises(ConfigurationError):
        _settings(tmp_path, rate_limit_window_seconds=0).validate()


async def test_queued_scan_can_be_cancelled(
    service: ServiceContext,
    vulnerable_source,
) -> None:
    project = service.make_checkout({"app.py": vulnerable_source()})
    await service.create_repository(project)
    job = (await service.submit_scan(idempotency_key="cancel-me")).json()

    cancelled = await service.client.post(
        f"/api/v1/tenants/{service.tenant}/scans/{job['id']}/cancel",
        headers=service.headers("dev-user"),
    )
    assert cancelled.status_code == 200, cancelled.text
    body = cancelled.json()
    assert body["status"] == "cancelled"
    assert body["error"] == "cancelled by dev-user"

    # A cancelled job is terminal and is never claimed by a worker.
    await service.run_worker()
    async with service.session_factory() as session:
        assert (
            await session.scalar(
                select(Evidence).where(Evidence.scan_job_id == uuid.UUID(job["id"]))
            )
            is None
        )
        stored = await session.get(ScanJob, uuid.UUID(job["id"]))
        assert stored is not None
        assert stored.status == "cancelled"

    again = await service.client.post(
        f"/api/v1/tenants/{service.tenant}/scans/{job['id']}/cancel",
        headers=service.headers("dev-user"),
    )
    assert again.status_code == 409

    missing = await service.client.post(
        f"/api/v1/tenants/{service.tenant}/scans/{uuid.uuid4()}/cancel",
        headers=service.headers("dev-user"),
    )
    assert missing.status_code == 404


async def test_worker_honours_cancellation_flag(
    service: ServiceContext,
    vulnerable_source,
) -> None:
    project = service.make_checkout({"app.py": vulnerable_source()})
    await service.create_repository(project)
    job = (await service.submit_scan(idempotency_key="cancel-before-claim")).json()

    async with service.session_factory() as session:
        stored = await session.get(ScanJob, uuid.UUID(job["id"]))
        assert stored is not None
        stored.cancel_requested = True
        await session.commit()

    assert await service.run_worker() is True
    detail = await service.client.get(
        f"/api/v1/tenants/{service.tenant}/scans/{job['id']}",
        headers=service.headers("dev-user"),
    )
    assert detail.status_code == 200
    assert detail.json()["status"] == "cancelled"


async def test_cancelled_retry_keeps_artifact_blob_referenced_by_prior_row(
    service: ServiceContext,
    vulnerable_source,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    project = service.make_checkout({"app.py": vulnerable_source()})
    await service.create_repository(project)
    job = (await service.submit_scan(idempotency_key="cancel-artifact")).json()
    job_id = uuid.UUID(job["id"])

    assert await service.run_worker() is True
    async with service.session_factory() as session:
        artifact = await session.scalar(select(Artifact).where(Artifact.scan_job_id == job_id))
        assert artifact is not None
        storage_key = artifact.storage_key
        # Simulate an earlier attempt that stored the artifact but failed
        # before committing evidence, then was redelivered.
        await session.execute(delete(Evidence).where(Evidence.scan_job_id == job_id))
        await session.execute(delete(Finding).where(Finding.scan_job_id == job_id))
        stored = await session.get(ScanJob, job_id)
        assert stored is not None
        stored.status = "queued"
        stored.error = None
        stored.locked_at = None
        stored.locked_by = None
        stored.cancel_requested = False
        await session.commit()

    calls = 0

    async def cancel_at_commit_checkpoint(_session: AsyncSession, _job: ScanJob) -> bool:
        nonlocal calls
        calls += 1
        return calls >= 3

    monkeypatch.setattr(runner_module, "_cancellation_requested", cancel_at_commit_checkpoint)

    assert await service.run_worker() is True
    async with service.session_factory() as session:
        stored = await session.get(ScanJob, job_id)
        assert stored is not None
        assert stored.status == "cancelled"
        assert (
            await session.scalar(
                select(func.count()).select_from(Evidence).where(Evidence.scan_job_id == job_id)
            )
            == 0
        )
        artifact = await session.scalar(select(Artifact).where(Artifact.scan_job_id == job_id))
        assert artifact is not None
        assert artifact.storage_key == storage_key

    # The previous attempt's artifact row still references the blob, so the
    # cancelled attempt must not delete it.
    store = create_artifact_store(service.settings)
    assert await store.get(storage_key)


async def test_running_cancel_requests_worker_checkpoint(
    service: ServiceContext,
    vulnerable_source,
) -> None:
    project = service.make_checkout({"app.py": vulnerable_source()})
    await service.create_repository(project)
    job = (await service.submit_scan(idempotency_key="running-cancel")).json()
    job_id = uuid.UUID(job["id"])

    async with service.session_factory() as session:
        claimed = await claim_job(
            session,
            worker_id="test-worker",
            postgres=service.settings.is_postgres,
        )
        assert claimed is not None
        result = await cancel_scan_job(session, claimed, requested_by="dev-user")
        assert result.immediate is False
        assert result.job.cancel_requested is True
        # Release the synthetic lock so recovery does not interfere with cleanup.
        claimed.status = "queued"
        claimed.cancel_requested = True
        claimed.locked_at = None
        claimed.locked_by = None
        await session.commit()

    assert await service.run_worker() is True
    async with service.session_factory() as session:
        assert (
            await session.scalar(
                select(func.count()).select_from(Evidence).where(Evidence.scan_job_id == job_id)
            )
            == 0
        )


async def test_revoked_token_is_rejected(service: ServiceContext) -> None:
    token = service.token("dev-user")
    headers = {"Authorization": f"Bearer {token}"}
    assert (await service.client.get("/api/v1/me", headers=headers)).status_code == 200

    revoked = await service.client.post("/api/v1/auth/revoke", headers=headers)
    assert revoked.status_code == 204, revoked.text

    rejected = await service.client.get("/api/v1/me", headers=headers)
    assert rejected.status_code == 401
    assert rejected.json()["detail"] == "Token has been revoked"

    # Revocation is idempotent only for a still-valid token; a second call with
    # the revoked token is rejected at authentication time.
    second = await service.client.post("/api/v1/auth/revoke", headers=headers)
    assert second.status_code == 401

    # New tokens for the same subject continue to work.
    assert (
        await service.client.get("/api/v1/me", headers=service.headers("dev-user"))
    ).status_code == 200


async def test_revoking_a_token_without_jti_is_rejected(service: ServiceContext) -> None:
    now = datetime.now(UTC)
    token = jwt.encode(
        {
            "sub": "dev-user",
            "iat": now,
            "exp": now + timedelta(hours=1),
            "iss": "test-issuer",
        },
        TEST_SECRET,
        algorithm="HS256",
    )
    response = await service.client.post(
        "/api/v1/auth/revoke",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert response.status_code == 400
    assert "jti" in response.json()["detail"]


async def test_dashboard_session_is_revoked(service: ServiceContext) -> None:
    token = service.token("dev-user")
    created = await service.client.post("/api/v1/auth/session", json={"token": token})
    assert created.status_code == 200
    assert (await service.client.get(f"/dashboard/{service.tenant}")).status_code == 200

    # Revoke from a separate client so the dashboard cookie jar is untouched.
    transport = httpx.ASGITransport(app=service.app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as other:
        assert (
            await other.post(
                "/api/v1/auth/revoke",
                headers={"Authorization": f"Bearer {token}"},
            )
        ).status_code == 204
    assert (await service.client.get(f"/dashboard/{service.tenant}")).status_code == 401
