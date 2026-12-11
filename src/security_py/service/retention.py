"""Run artifact retention for the configured object store.

The service never deletes artifacts automatically. Operators run
``security-admin prune-artifacts`` with an explicit retention window so
evidence and SARIF/SBOM blobs are not lost by surprise.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from .artifacts import create_artifact_store
from .config import ServiceSettings
from .db import create_engine, create_session_factory
from .models import Artifact, Tenant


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
    if batch_size <= 0:
        raise RetentionError("Batch size must be positive")

    cutoff = datetime.now(UTC) - timedelta(days=older_than_days)
    engine = create_engine(settings)
    sessions = create_session_factory(engine)
    store = create_artifact_store(settings)
    try:
        async with sessions() as session:
            tenant_id = None
            if tenant_slug is not None:
                tenant = await session.scalar(select(Tenant).where(Tenant.slug == tenant_slug))
                if tenant is None:
                    raise RetentionError(f"Tenant {tenant_slug!r} does not exist")
                tenant_id = tenant.id

            if dry_run:
                return await _dry_run(
                    session,
                    cutoff=cutoff,
                    tenant_id=tenant_id,
                )

            deleted = 0
            deleted_bytes = 0
            failed = 0
            while True:
                statement = (
                    select(Artifact)
                    .where(Artifact.created_at < cutoff)
                    .order_by(Artifact.created_at, Artifact.id)
                    .limit(batch_size)
                )
                if tenant_id is not None:
                    statement = statement.where(Artifact.tenant_id == tenant_id)
                artifacts = list(await session.scalars(statement))
                if not artifacts:
                    break

                batch_deleted = 0
                for artifact in artifacts:
                    try:
                        await store.delete(artifact.storage_key)
                    except Exception:  # noqa: BLE001 - any backend error keeps the row
                        # Keep the row so the next run can retry the blob.
                        failed += 1
                        continue
                    deleted += 1
                    deleted_bytes += artifact.size_bytes
                    batch_deleted += 1
                    await session.delete(artifact)
                await session.commit()
                if batch_deleted == 0:
                    # Every row in this batch failed; avoid an infinite loop.
                    break

            return RetentionReport(
                cutoff=cutoff,
                deleted=deleted,
                deleted_bytes=deleted_bytes,
                failed=failed,
                dry_run=False,
            )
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
