"""Run artifact retention for the configured object store.

The service never deletes artifacts automatically. Operators explicitly enable
the opt-in retention component or run ``security-admin prune-artifacts`` with a
retention window. Every pass is serialized by a run lock and recorded in
``retention_runs`` so the API can expose bounded metrics without leaking
artifact paths, credentials, or tenant data.
"""

from __future__ import annotations

import threading
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from uuid import UUID

from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from .artifacts import create_artifact_store
from .config import ServiceSettings
from .db import create_engine, create_session_factory
from .models import Artifact, RetentionRun, Tenant

_RETENTION_LOCK_ID = 0x41494441
_MAX_BATCH_SIZE = 1000
_SQLITE_RUN_LOCK = threading.Lock()


class RetentionError(RuntimeError):
    """Raised when a retention request is invalid or cannot run."""


@dataclass(frozen=True)
class RetentionReport:
    """Summary of one retention pass."""

    cutoff: datetime
    deleted: int
    deleted_bytes: int
    failed: int
    dry_run: bool
    status: str = "succeeded"
    locked: bool = False
    run_id: UUID | None = None


@asynccontextmanager
async def _run_lock(engine: AsyncEngine, settings: ServiceSettings) -> AsyncIterator[bool]:
    """Serialize retention passes across pods using PostgreSQL advisory locks."""
    if settings.is_postgres:
        async with engine.connect() as connection:
            acquired = bool(
                await connection.scalar(
                    text("SELECT pg_try_advisory_lock(:key)"),
                    {"key": _RETENTION_LOCK_ID},
                )
            )
            if not acquired:
                yield False
                return
            try:
                yield True
            finally:
                await connection.execute(
                    text("SELECT pg_advisory_unlock(:key)"),
                    {"key": _RETENTION_LOCK_ID},
                )
                await connection.commit()
        return

    # SQLite is only used by the offline test suite; a process-local lock still
    # prevents two retained passes from interleaving in the same process.
    acquired = _SQLITE_RUN_LOCK.acquire(blocking=False)
    try:
        yield acquired
    finally:
        if acquired:
            _SQLITE_RUN_LOCK.release()


async def _mark_run_failed(
    sessions: async_sessionmaker[AsyncSession],
    run_id: UUID,
    exc: Exception,
) -> None:
    try:
        async with sessions() as session:
            run = await session.get(RetentionRun, run_id)
            if run is None:
                return
            run.status = "failed"
            run.finished_at = datetime.now(UTC)
            run.error = type(exc).__name__[:120]
            await session.commit()
    except Exception:  # noqa: BLE001 - preserve the original failure
        return


async def prune_artifacts(
    settings: ServiceSettings,
    *,
    older_than_days: int,
    tenant_slug: str | None = None,
    dry_run: bool = False,
    batch_size: int = 200,
) -> RetentionReport:
    """Delete artifact rows and blobs older than ``older_than_days``."""
    if older_than_days <= 0:
        raise RetentionError("Retention window must be at least one day")
    if not 1 <= batch_size <= _MAX_BATCH_SIZE:
        raise RetentionError(f"Batch size must be between 1 and {_MAX_BATCH_SIZE}")

    started_at = datetime.now(UTC)
    cutoff = started_at - timedelta(days=older_than_days)
    engine = create_engine(settings)
    sessions = create_session_factory(engine)
    store = create_artifact_store(settings)
    try:
        async with _run_lock(engine, settings) as acquired:
            if not acquired:
                async with sessions() as session:
                    locked_run = RetentionRun(
                        started_at=started_at,
                        finished_at=started_at,
                        status="locked",
                        dry_run=dry_run,
                        tenant_slug=tenant_slug,
                        retention_days=older_than_days,
                        batch_size=batch_size,
                        cutoff=cutoff,
                    )
                    session.add(locked_run)
                    await session.commit()
                    locked_run_id = locked_run.id
                return RetentionReport(
                    cutoff=cutoff,
                    deleted=0,
                    deleted_bytes=0,
                    failed=0,
                    dry_run=dry_run,
                    status="locked",
                    locked=True,
                    run_id=locked_run_id,
                )

            async with sessions() as session:
                run = RetentionRun(
                    started_at=started_at,
                    status="running",
                    dry_run=dry_run,
                    tenant_slug=tenant_slug,
                    retention_days=older_than_days,
                    batch_size=batch_size,
                    cutoff=cutoff,
                )
                session.add(run)
                await session.commit()
                run_id = run.id

                try:
                    tenant_id = None
                    if tenant_slug is not None:
                        tenant = await session.scalar(
                            select(Tenant).where(Tenant.slug == tenant_slug)
                        )
                        if tenant is None:
                            raise RetentionError(f"Tenant {tenant_slug!r} does not exist")
                        tenant_id = tenant.id

                    if dry_run:
                        report = await _dry_run(
                            session,
                            cutoff=cutoff,
                            tenant_id=tenant_id,
                        )
                        run.status = "succeeded"
                        run.finished_at = datetime.now(UTC)
                        run.deleted = report.deleted
                        run.deleted_bytes = report.deleted_bytes
                        run.failed = 0
                        await session.commit()
                        return RetentionReport(
                            cutoff=report.cutoff,
                            deleted=report.deleted,
                            deleted_bytes=report.deleted_bytes,
                            failed=0,
                            dry_run=True,
                            status="succeeded",
                            run_id=run_id,
                        )

                    deleted = 0
                    deleted_bytes = 0
                    failed = 0
                    failed_ids: set[UUID] = set()
                    while True:
                        statement = (
                            select(Artifact)
                            .where(Artifact.created_at < cutoff)
                            .order_by(Artifact.created_at, Artifact.id)
                            .limit(batch_size)
                        )
                        if tenant_id is not None:
                            statement = statement.where(Artifact.tenant_id == tenant_id)
                        if failed_ids:
                            statement = statement.where(Artifact.id.not_in(failed_ids))
                        artifacts = list(await session.scalars(statement))
                        if not artifacts:
                            break

                        batch_deleted = 0
                        for artifact in artifacts:
                            try:
                                await store.delete(artifact.storage_key)
                            except Exception:  # noqa: BLE001 - any backend error keeps the row
                                # Keep the row so the next run can retry the blob,
                                # and avoid retrying it forever in this pass.
                                failed += 1
                                failed_ids.add(artifact.id)
                                continue
                            deleted += 1
                            deleted_bytes += artifact.size_bytes
                            batch_deleted += 1
                            await session.delete(artifact)
                        await session.commit()
                        if batch_deleted == 0:
                            break

                    status = "failed" if failed else "succeeded"
                    run.status = status
                    run.finished_at = datetime.now(UTC)
                    run.deleted = deleted
                    run.deleted_bytes = deleted_bytes
                    run.failed = failed
                    await session.commit()
                    return RetentionReport(
                        cutoff=cutoff,
                        deleted=deleted,
                        deleted_bytes=deleted_bytes,
                        failed=failed,
                        dry_run=False,
                        status=status,
                        run_id=run_id,
                    )
                except Exception as exc:
                    await session.rollback()
                    await _mark_run_failed(sessions, run_id, exc)
                    raise
    finally:
        await engine.dispose()


async def _dry_run(
    session: AsyncSession,
    *,
    cutoff: datetime,
    tenant_id: UUID | None,
) -> RetentionReport:
    conditions = [Artifact.created_at < cutoff]
    if tenant_id is not None:
        conditions.append(Artifact.tenant_id == tenant_id)
    row = (
        await session.execute(
            select(func.count(), func.coalesce(func.sum(Artifact.size_bytes), 0)).where(*conditions)
        )
    ).one()
    count = int(row[0] or 0)
    size = int(row[1] or 0)
    return RetentionReport(
        cutoff=cutoff,
        deleted=count,
        deleted_bytes=size,
        failed=0,
        dry_run=True,
    )


__all__ = ["RetentionError", "RetentionReport", "prune_artifacts"]
