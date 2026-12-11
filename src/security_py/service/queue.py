"""PostgreSQL-backed scan queue.

Jobs are claimed with ``SELECT ... FOR UPDATE SKIP LOCKED`` so multiple workers
can drain the queue without ever claiming the same job. SQLite (tests) runs the
same queries without the locking clause and serialises writers itself.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import case, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from .models import ScanJob

STATUS_QUEUED = "queued"
STATUS_RUNNING = "running"
STATUS_SUCCEEDED = "succeeded"
STATUS_FAILED = "failed"
STATUS_CANCELLED = "cancelled"


class CancellationError(RuntimeError):
    """Raised when a job can no longer be cancelled."""


@dataclass(frozen=True)
class CancellationResult:
    """Whether cancellation completed now or waits for a worker checkpoint."""

    immediate: bool
    job: ScanJob


@dataclass(frozen=True)
class EnqueueResult:
    """The queued job plus whether this call created it."""

    job: ScanJob
    created: bool


async def enqueue_scan(
    session: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    repository_id: uuid.UUID,
    commit_sha: str,
    idempotency_key: str,
    max_attempts: int = 3,
    model_metadata: dict[str, Any] | None = None,
) -> EnqueueResult:
    """Create a queued job, reusing an existing job for the same key."""
    existing = await _find_by_key(session, tenant_id, idempotency_key)
    if existing is not None:
        return EnqueueResult(job=existing, created=False)

    job = ScanJob(
        tenant_id=tenant_id,
        repository_id=repository_id,
        commit_sha=commit_sha,
        status=STATUS_QUEUED,
        idempotency_key=idempotency_key,
        max_attempts=max_attempts,
        model_metadata=model_metadata,
    )
    session.add(job)
    try:
        await session.flush()
    except IntegrityError:
        await session.rollback()
        existing = await _find_by_key(session, tenant_id, idempotency_key)
        if existing is None:
            raise
        return EnqueueResult(job=existing, created=False)

    await session.commit()
    return EnqueueResult(job=job, created=True)


async def _find_by_key(
    session: AsyncSession, tenant_id: uuid.UUID, idempotency_key: str
) -> ScanJob | None:
    job: ScanJob | None = await session.scalar(
        select(ScanJob).where(
            ScanJob.tenant_id == tenant_id,
            ScanJob.idempotency_key == idempotency_key,
        )
    )
    return job


async def claim_job(
    session: AsyncSession,
    *,
    worker_id: str,
    postgres: bool,
    now: datetime | None = None,
) -> ScanJob | None:
    """Atomically claim the oldest available job."""
    timestamp = now or datetime.now(UTC)
    statement = (
        select(ScanJob)
        .where(ScanJob.status == STATUS_QUEUED, ScanJob.available_at <= timestamp)
        .order_by(ScanJob.created_at, ScanJob.id)
        .limit(1)
    )
    if postgres:
        statement = statement.with_for_update(skip_locked=True)

    job = await session.scalar(statement)
    if job is None:
        await session.rollback()
        return None

    job.status = STATUS_RUNNING
    job.locked_at = timestamp
    job.locked_by = worker_id
    job.attempts += 1
    job.updated_at = timestamp
    await session.commit()
    return job


async def recover_stale_jobs(
    session: AsyncSession,
    *,
    visibility_timeout_seconds: int,
    now: datetime | None = None,
) -> int:
    """Requeue or fail jobs whose worker lock expired."""
    timestamp = now or datetime.now(UTC)
    cutoff = timestamp - timedelta(seconds=visibility_timeout_seconds)
    exhausted = ScanJob.attempts >= ScanJob.max_attempts

    result = await session.execute(
        update(ScanJob)
        .where(ScanJob.status == STATUS_RUNNING, ScanJob.locked_at < cutoff)
        .values(
            status=case(
                (ScanJob.cancel_requested.is_(True), STATUS_CANCELLED),
                (exhausted, STATUS_FAILED),
                else_=STATUS_QUEUED,
            ),
            error=case(
                (ScanJob.cancel_requested.is_(True), "cancelled while running"),
                (exhausted, "worker lock expired after max attempts"),
                else_=None,
            ),
            available_at=timestamp,
            locked_at=None,
            locked_by=None,
            updated_at=timestamp,
        )
    )
    await session.commit()
    return int(getattr(result, "rowcount", 0) or 0)


async def retry_or_fail(
    session: AsyncSession,
    job_id: uuid.UUID,
    error: str,
    *,
    now: datetime | None = None,
) -> None:
    """Requeue a failed attempt with bounded backoff, or mark it failed."""
    job = await session.get(ScanJob, job_id)
    if job is None:
        return
    timestamp = now or datetime.now(UTC)
    job.error = error[:500]
    job.locked_at = None
    job.locked_by = None
    job.updated_at = timestamp
    if job.cancel_requested:
        job.status = STATUS_CANCELLED
        job.error = "cancelled"
    elif job.attempts < job.max_attempts:
        job.status = STATUS_QUEUED
        backoff = min(2 ** max(job.attempts, 1), 60)
        job.available_at = timestamp + timedelta(seconds=backoff)
    else:
        job.status = STATUS_FAILED
    await session.commit()


async def cancel_scan_job(
    session: AsyncSession,
    job: ScanJob,
    *,
    requested_by: str,
    now: datetime | None = None,
) -> CancellationResult:
    """Cancel a queued job or ask a worker to stop at its next checkpoint."""
    if job.status == STATUS_QUEUED:
        timestamp = now or datetime.now(UTC)
        job.status = STATUS_CANCELLED
        job.error = f"cancelled by {requested_by}"[:500]
        job.cancel_requested = True
        job.locked_at = None
        job.locked_by = None
        job.updated_at = timestamp
        await session.commit()
        return CancellationResult(immediate=True, job=job)

    if job.status == STATUS_RUNNING:
        job.cancel_requested = True
        job.updated_at = now or datetime.now(UTC)
        await session.commit()
        return CancellationResult(immediate=False, job=job)

    raise CancellationError("Only queued or running scans can be cancelled")
