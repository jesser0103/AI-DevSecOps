"""Worker entry point and scan execution."""

from __future__ import annotations

import asyncio
import logging
import os
import socket
import time
import uuid
from datetime import UTC, datetime
from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as package_version

from opentelemetry import trace
from opentelemetry.trace import Status, StatusCode
from sqlalchemy import delete, or_, select
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from ..service.artifacts import (
    ArtifactStore,
    artifact_storage_key,
    canonical_json_bytes,
    create_artifact_store,
    digest_bytes,
)
from ..service.config import ServiceSettings
from ..service.db import create_engine, create_session_factory
from ..service.evidence import build_scan_evidence, verify_scan_evidence
from ..service.llm import resolve_scan_model
from ..service.metrics import ServiceMetrics
from ..service.models import Artifact, Evidence, Finding, Override, Repository, ScanJob
from ..service.queue import (
    STATUS_CANCELLED,
    STATUS_SUCCEEDED,
    claim_job,
    recover_stale_jobs,
    retry_or_fail,
)
from ..service.sandbox import Sandbox, create_sandbox
from ..service.scanning import apply_overrides
from ..service.telemetry import configure_telemetry, sanitize_attributes
from ..service.workspace import prepare_workspace

logger = logging.getLogger(__name__)


def _scanner_version() -> str:
    try:
        return package_version("security_py")
    except PackageNotFoundError:
        return "0.0.0"


def default_worker_id() -> str:
    """Return a stable-enough identifier for lock ownership."""
    return f"{socket.gethostname()}-{os.getpid()}"


def _finalize_cancellation(job: ScanJob, *, now: datetime | None = None) -> None:
    """Mark a claimed job cancelled without producing evidence."""
    job.status = STATUS_CANCELLED
    job.error = "cancelled"
    job.locked_at = None
    job.locked_by = None
    job.updated_at = now or datetime.now(UTC)


async def _cancellation_requested(session: AsyncSession, job: ScanJob) -> bool:
    """Re-read the cancellation flag so API requests are observed mid-run."""
    await session.refresh(job, attribute_names=["status", "cancel_requested"])
    return job.status == STATUS_CANCELLED or job.cancel_requested


class ScanWorker:
    """Claims queued scans, runs the scanner, and stores findings and evidence."""

    def __init__(
        self,
        settings: ServiceSettings,
        *,
        worker_id: str | None = None,
        metrics: ServiceMetrics | None = None,
    ) -> None:
        self._settings = settings
        self._worker_id = worker_id or default_worker_id()
        self._engine: AsyncEngine = create_engine(settings)
        self._sessions: async_sessionmaker[AsyncSession] = create_session_factory(self._engine)
        self._artifacts: ArtifactStore = create_artifact_store(settings)
        self._sandbox: Sandbox = create_sandbox(settings)
        self._metrics = metrics if metrics is not None else ServiceMetrics()
        if settings.otel_enabled:
            configure_telemetry(settings)
        self._tracer = trace.get_tracer("security_py.worker")

    @property
    def worker_id(self) -> str:
        return self._worker_id

    @property
    def metrics(self) -> ServiceMetrics:
        return self._metrics

    async def close(self) -> None:
        await self._engine.dispose()

    async def run_once(self) -> bool:
        """Recover stale jobs, claim one job, and process it.

        Returns True when a job was claimed, False when the queue is empty.
        """
        async with self._sessions() as session:
            recovered = await recover_stale_jobs(
                session,
                visibility_timeout_seconds=self._settings.worker_visibility_timeout_seconds,
            )
            if recovered:
                self._metrics.stale_jobs_recovered.inc(recovered)
            job = await claim_job(
                session,
                worker_id=self._worker_id,
                postgres=self._settings.is_postgres,
            )
            if job is None:
                return False

            job_id = job.id
            attempts = job.attempts
            max_attempts = job.max_attempts
            started = time.perf_counter()
            try:
                with self._tracer.start_as_current_span("scan.process") as span:
                    span.set_attributes(
                        sanitize_attributes(
                            {
                                "scan.job_id": str(job_id),
                                "worker.id": self._worker_id,
                                "scan.attempt": attempts,
                            }
                        )
                    )
                    try:
                        cancelled = await self._process(session, job_id)
                    except Exception as exc:
                        span.set_attribute("error.type", type(exc).__name__[:128])
                        span.set_status(Status(StatusCode.ERROR, "scan failed"))
                        raise
                    span.set_status(Status(StatusCode.OK))
                self._metrics.scan_attempts.labels(
                    outcome="cancelled" if cancelled else "succeeded"
                ).inc()
            except Exception as exc:
                await session.rollback()
                logger.exception("Scan job %s failed", job_id)
                await retry_or_fail(
                    session,
                    job_id,
                    f"{type(exc).__name__}: {exc}",
                )
                outcome = "failed" if attempts >= max_attempts else "retry"
                self._metrics.scan_attempts.labels(outcome=outcome).inc()
            finally:
                self._metrics.scan_duration.observe(time.perf_counter() - started)
            return True

    async def run_forever(self, stop_event: asyncio.Event | None = None) -> None:
        """Poll until stopped, sleeping only when no work is available."""
        logger.info("Worker %s started", self._worker_id)
        while stop_event is None or not stop_event.is_set():
            try:
                processed = await self.run_once()
            except Exception:
                logger.exception("Worker loop error")
                processed = False
            if not processed:
                try:
                    if stop_event is None:
                        await asyncio.sleep(self._settings.worker_poll_seconds)
                    else:
                        await asyncio.wait_for(
                            stop_event.wait(), timeout=self._settings.worker_poll_seconds
                        )
                except TimeoutError:
                    pass
        logger.info("Worker %s stopped", self._worker_id)

    async def _process(self, session: AsyncSession, job_id: uuid.UUID) -> bool:
        """Process one claimed job and report whether it was cancelled."""
        job = await session.get(ScanJob, job_id)
        if job is None:
            return False

        existing = await session.scalar(select(Evidence).where(Evidence.scan_job_id == job.id))
        if existing is not None:
            # A retry after a partial failure must not create a second evidence row.
            decision = str(existing.decision)
            job.status = STATUS_SUCCEEDED
            job.error = None
            job.locked_at = None
            job.locked_by = None
            job.updated_at = datetime.now(UTC)
            await session.commit()
            self._metrics.scan_completions.labels(decision=decision).inc()
            return False

        if await _cancellation_requested(session, job):
            _finalize_cancellation(job)
            await session.commit()
            return True

        repository = await session.get(Repository, job.repository_id)
        if repository is None or repository.tenant_id != job.tenant_id:
            raise RuntimeError("Scan job references a repository outside its tenant")

        workspace = await prepare_workspace(
            self._settings,
            tenant_id=job.tenant_id,
            scan_job_id=job.id,
            repository=repository,
            commit_sha=job.commit_sha,
        )
        try:
            outcome = await self._sandbox.scan(workspace.root)
            resolved_model = await resolve_scan_model(
                root=workspace.root,
                settings=self._settings,
                declared=job.model_metadata,
            )
        finally:
            await workspace.aclose()

        if await _cancellation_requested(session, job):
            _finalize_cancellation(job)
            await session.commit()
            return True

        now = datetime.now(UTC)
        overrides = await self._active_overrides(session, job=job, now=now)
        findings, applied = apply_overrides(outcome.findings, overrides)

        sarif_bytes = canonical_json_bytes(outcome.sarif)
        sarif_digest = digest_bytes(sarif_bytes)
        storage_key = artifact_storage_key(
            tenant_id=job.tenant_id,
            repository_id=job.repository_id,
            scan_job_id=job.id,
            kind="sarif",
            digest=sarif_digest,
        )
        artifact = await session.scalar(
            select(Artifact).where(
                Artifact.scan_job_id == job.id,
                Artifact.kind == "sarif",
            )
        )
        previous_storage_key = artifact.storage_key if artifact is not None else None
        await self._artifacts.put(
            storage_key,
            sarif_bytes,
            media_type="application/sarif+json",
        )
        artifact_descriptor = {
            "kind": "sarif",
            "media_type": "application/sarif+json",
            "digest": sarif_digest,
            "size_bytes": len(sarif_bytes),
        }

        evidence_payload = build_scan_evidence(
            tenant_id=str(job.tenant_id),
            repository=repository.slug,
            commit_sha=job.commit_sha,
            scan_job_id=str(job.id),
            source_tree_digest=outcome.source_tree_digest,
            findings=findings,
            sarif=outcome.sarif,
            overrides=applied,
            scanner_version=_scanner_version(),
            artifacts=[artifact_descriptor],
            model=resolved_model.model.as_evidence(),
            ai=resolved_model.ai.as_evidence(),
        )
        verification = verify_scan_evidence(evidence_payload)
        self._metrics.evidence_verifications.labels(
            source="worker",
            valid=str(verification.valid).lower(),
        ).inc()
        if not verification.valid:
            raise RuntimeError(
                "Generated evidence failed self-verification: " + "; ".join(verification.errors)
            )

        # Replace any findings left by an earlier attempt, then insert this snapshot.
        await session.execute(delete(Finding).where(Finding.scan_job_id == job.id))
        for finding in findings:
            session.add(
                Finding(
                    tenant_id=job.tenant_id,
                    repository_id=job.repository_id,
                    scan_job_id=job.id,
                    rule_id=str(finding["rule_id"]),
                    severity=str(finding["severity"]),
                    category=str(finding["category"]),
                    title=str(finding["title"]),
                    message=str(finding["message"]),
                    file_path=str(finding["file"]),
                    line=int(finding["line"]),
                    remediation=str(finding["remediation"]),
                    fingerprint=str(finding["fingerprint"]),
                    status=str(finding.get("status", "open")),
                    remediation_status="open",
                )
            )

        session.add(
            Evidence(
                tenant_id=job.tenant_id,
                repository_id=job.repository_id,
                scan_job_id=job.id,
                commit_sha=job.commit_sha,
                decision=str(evidence_payload["decision"]),
                receipt_digest=str(evidence_payload["receipt_digest"]),
                payload=evidence_payload,
            )
        )

        if artifact is None:
            session.add(
                Artifact(
                    tenant_id=job.tenant_id,
                    repository_id=job.repository_id,
                    scan_job_id=job.id,
                    commit_sha=job.commit_sha,
                    kind="sarif",
                    media_type="application/sarif+json",
                    digest=sarif_digest,
                    size_bytes=len(sarif_bytes),
                    storage_backend=self._settings.artifact_backend,
                    storage_key=storage_key,
                )
            )
        else:
            artifact.media_type = "application/sarif+json"
            artifact.digest = sarif_digest
            artifact.size_bytes = len(sarif_bytes)
            artifact.storage_backend = self._settings.artifact_backend
            artifact.storage_key = storage_key

        if await _cancellation_requested(session, job):
            await session.rollback()
            if previous_storage_key is None or previous_storage_key != storage_key:
                try:
                    await self._artifacts.delete(storage_key)
                except Exception:
                    logger.warning(
                        "Unable to remove cancelled artifact %s",
                        storage_key,
                        exc_info=True,
                    )
            refreshed = await session.get(ScanJob, job_id)
            if refreshed is not None:
                _finalize_cancellation(refreshed)
                await session.commit()
            return True

        job.status = STATUS_SUCCEEDED
        job.error = None
        job.locked_at = None
        job.locked_by = None
        job.updated_at = now
        await session.commit()
        self._metrics.scan_completions.labels(decision=str(evidence_payload["decision"])).inc()
        for finding in findings:
            self._metrics.findings.labels(severity=str(finding["severity"])).inc()
        self._metrics.artifacts_stored.labels(
            kind="sarif",
            backend=self._settings.artifact_backend,
        ).inc()
        self._metrics.artifact_bytes.labels(
            kind="sarif",
            backend=self._settings.artifact_backend,
        ).inc(len(sarif_bytes))
        return False

    async def _active_overrides(
        self,
        session: AsyncSession,
        *,
        job: ScanJob,
        now: datetime,
    ) -> list[dict[str, object]]:
        rows = (
            await session.scalars(
                select(Override).where(
                    Override.tenant_id == job.tenant_id,
                    Override.revoked_at.is_(None),
                    Override.expires_at > now,
                    or_(
                        Override.repository_id.is_(None),
                        Override.repository_id == job.repository_id,
                    ),
                )
            )
        ).all()
        return [
            {
                "rule_id": row.rule_id,
                "file_pattern": row.file_pattern,
                "owner": row.owner,
                "reason": row.reason,
                "ticket": row.ticket,
                "expires_at": row.expires_at.isoformat(),
            }
            for row in rows
        ]


__all__ = ["ScanWorker", "default_worker_id"]
