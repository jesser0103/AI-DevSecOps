"""Artifact retention tests: dry runs, tenant scoping, and blob deletion."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select

from security_py.service.models import Artifact
from security_py.service.retention import RetentionError, prune_artifacts
from tests.service.conftest import ServiceContext


async def _aged_artifact(service: ServiceContext, vulnerable_source) -> tuple[uuid.UUID, str]:
    project = service.make_checkout({"app.py": vulnerable_source()})
    await service.create_repository(project)
    job = (await service.submit_scan(idempotency_key="retention")).json()
    assert await service.run_worker() is True

    async with service.session_factory() as session:
        artifact = await session.scalar(
            select(Artifact).where(Artifact.scan_job_id == uuid.UUID(job["id"]))
        )
        assert artifact is not None
        artifact.created_at = datetime.now(UTC) - timedelta(days=30)
        await session.commit()
        return artifact.id, artifact.storage_key


async def test_artifact_retention_dry_run_and_delete(
    service: ServiceContext,
    vulnerable_source,
) -> None:
    artifact_id, storage_key = await _aged_artifact(service, vulnerable_source)
    target = service.settings.artifact_root / storage_key
    assert target.exists()

    foreign = await prune_artifacts(
        service.settings,
        older_than_days=7,
        tenant_slug=service.other_tenant,
    )
    assert foreign.deleted == 0
    assert target.exists()

    dry = await prune_artifacts(
        service.settings,
        older_than_days=7,
        tenant_slug=service.tenant,
        dry_run=True,
    )
    assert dry.dry_run is True
    assert dry.deleted == 1
    assert dry.deleted_bytes > 0
    assert target.exists()

    async with service.session_factory() as session:
        assert await session.scalar(select(Artifact).where(Artifact.id == artifact_id)) is not None

    report = await prune_artifacts(
        service.settings,
        older_than_days=7,
        tenant_slug=service.tenant,
    )
    assert report.deleted == 1
    assert report.failed == 0
    assert not target.exists()

    async with service.session_factory() as session:
        assert await session.scalar(select(Artifact).where(Artifact.id == artifact_id)) is None


async def test_retention_requires_a_positive_window(service: ServiceContext) -> None:
    with pytest.raises(RetentionError):
        await prune_artifacts(service.settings, older_than_days=0)
    with pytest.raises(RetentionError):
        await prune_artifacts(service.settings, older_than_days=7, batch_size=0)
    with pytest.raises(RetentionError):
        await prune_artifacts(service.settings, older_than_days=7, tenant_slug="missing")
