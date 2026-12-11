"""Queue recovery, retry, and duplicate-evidence tests."""

from __future__ import annotations

import shutil
import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select

from security_py.service.models import Evidence, Finding, ScanJob
from security_py.service.queue import STATUS_QUEUED
from tests.service.conftest import ServiceContext


async def test_stale_worker_lock_is_recovered(service: ServiceContext, vulnerable_source) -> None:
    project = service.make_checkout({"app.py": vulnerable_source()})
    await service.create_repository(project)
    job_payload = (await service.submit_scan()).json()
    job_id = uuid.UUID(job_payload["id"])

    # Simulate a worker that died while holding the lock.
    async with service.session_factory() as session:
        job = await session.get(ScanJob, job_id)
        assert job is not None
        job.status = "running"
        job.locked_by = "dead-worker"
        job.locked_at = datetime.now(UTC) - timedelta(hours=1)
        job.attempts = 1
        await session.commit()

    assert await service.run_worker() is True

    detail = (
        await service.client.get(
            f"/api/v1/tenants/{service.tenant}/scans/{job_id}",
            headers=service.headers("dev-user"),
        )
    ).json()
    assert detail["status"] == "succeeded"
    assert detail["attempts"] == 2
    assert detail["decision"] == "BLOCK"

    async with service.session_factory() as session:
        evidence_count = await session.scalar(
            select(func.count()).select_from(Evidence).where(Evidence.scan_job_id == job_id)
        )
        finding_count = await session.scalar(
            select(func.count()).select_from(Finding).where(Finding.scan_job_id == job_id)
        )
    assert evidence_count == 1
    assert finding_count == 1


async def test_duplicate_delivery_does_not_duplicate_evidence(
    service: ServiceContext, vulnerable_source
) -> None:
    project = service.make_checkout({"app.py": vulnerable_source()})
    await service.create_repository(project)
    job_id = uuid.UUID((await service.submit_scan()).json()["id"])

    assert await service.run_worker() is True

    # Simulate a redelivered job after the evidence commit.
    async with service.session_factory() as session:
        job = await session.get(ScanJob, job_id)
        assert job is not None
        job.status = STATUS_QUEUED
        job.available_at = datetime.now(UTC)
        job.locked_at = None
        job.locked_by = None
        await session.commit()

    assert await service.run_worker() is True

    async with service.session_factory() as session:
        evidence_count = await session.scalar(
            select(func.count()).select_from(Evidence).where(Evidence.scan_job_id == job_id)
        )
        job = await session.get(ScanJob, job_id)
    assert evidence_count == 1
    assert job is not None
    assert job.status == "succeeded"


async def test_failed_job_is_marked_failed_after_max_attempts(
    service: ServiceContext, vulnerable_source
) -> None:
    project = service.make_checkout({"app.py": vulnerable_source()})
    await service.create_repository(project)
    job_id = uuid.UUID((await service.submit_scan()).json()["id"])

    async with service.session_factory() as session:
        job = await session.get(ScanJob, job_id)
        assert job is not None
        job.max_attempts = 1
        await session.commit()

    shutil.rmtree(project)
    assert await service.run_worker() is True

    async with service.session_factory() as session:
        job = await session.get(ScanJob, job_id)
        evidence_count = await session.scalar(
            select(func.count()).select_from(Evidence).where(Evidence.scan_job_id == job_id)
        )
    assert job is not None
    assert job.status == "failed"
    assert job.error is not None
    assert "FileNotFound" in job.error or "ScanPath" in job.error
    assert evidence_count == 0
