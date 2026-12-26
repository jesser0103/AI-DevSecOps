"""Prometheus metrics for the scan service and workers.

Labels are limited to identifiers, counts, durations, decisions, and bounded
enums. Source code, prompts, model responses, credentials, tokens, and raw
request URLs must never become metric labels or values.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Final
from wsgiref.simple_server import WSGIServer

from prometheus_client import (
    CollectorRegistry,
    Counter,
    Gauge,
    Histogram,
    generate_latest,
    start_http_server,
)
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from .models import RetentionRun, ScanJob
from .queue import (
    STATUS_CANCELLED,
    STATUS_FAILED,
    STATUS_QUEUED,
    STATUS_RUNNING,
    STATUS_SUCCEEDED,
)

SCAN_STATUSES: Final = (
    STATUS_QUEUED,
    STATUS_RUNNING,
    STATUS_SUCCEEDED,
    STATUS_FAILED,
    STATUS_CANCELLED,
)
_DURATION_BUCKETS: Final = (
    0.05,
    0.1,
    0.25,
    0.5,
    1.0,
    2.5,
    5.0,
    10.0,
    30.0,
    60.0,
    120.0,
    300.0,
    600.0,
)


class ServiceMetrics:
    """Owns a private registry so API and worker processes do not collide."""

    def __init__(self, registry: CollectorRegistry | None = None) -> None:
        self.registry = registry if registry is not None else CollectorRegistry()
        self.scan_submissions = Counter(
            "security_scan_submissions_total",
            "Scan submissions accepted by the API.",
            ("tenant", "result"),
            registry=self.registry,
        )
        self.scan_attempts = Counter(
            "security_scan_attempts_total",
            "Worker attempts to process a claimed scan job.",
            ("outcome",),
            registry=self.registry,
        )
        self.scan_completions = Counter(
            "security_scan_completions_total",
            "Scan jobs that produced or reused verified evidence.",
            ("decision",),
            registry=self.registry,
        )
        self.scan_duration = Histogram(
            "security_scan_duration_seconds",
            "Worker processing time per claimed job.",
            buckets=_DURATION_BUCKETS,
            registry=self.registry,
        )
        self.findings = Counter(
            "security_scan_findings_total",
            "Findings recorded by completed worker scans.",
            ("severity",),
            registry=self.registry,
        )
        self.evidence_verifications = Counter(
            "security_evidence_verifications_total",
            "Evidence verification results.",
            ("source", "valid"),
            registry=self.registry,
        )
        self.artifacts_stored = Counter(
            "security_artifacts_stored_total",
            "Artifacts written to the configured store.",
            ("kind", "backend"),
            registry=self.registry,
        )
        self.artifact_bytes = Counter(
            "security_artifact_bytes_total",
            "Bytes written to the configured artifact store.",
            ("kind", "backend"),
            registry=self.registry,
        )
        self.artifact_digest_mismatches = Counter(
            "security_artifact_digest_mismatches_total",
            "Artifact downloads whose content did not match the recorded digest.",
            registry=self.registry,
        )
        self.stale_jobs_recovered = Counter(
            "security_stale_jobs_recovered_total",
            "Expired worker locks requeued or failed.",
            registry=self.registry,
        )
        self.scan_cancellations = Counter(
            "security_scan_cancellations_total",
            "Scan cancellation outcomes.",
            ("tenant", "result"),
            registry=self.registry,
        )
        self.queue_jobs = Gauge(
            "security_scan_queue_jobs",
            "Scan jobs by current status, refreshed on scrape.",
            ("status",),
            registry=self.registry,
        )
        for status in SCAN_STATUSES:
            self.queue_jobs.labels(status=status).set(0)
        self.queue_oldest_seconds = Gauge(
            "security_scan_queue_oldest_seconds",
            "Age in seconds of the oldest queued scan job.",
            registry=self.registry,
        )
        self.http_requests = Counter(
            "security_http_requests_total",
            "HTTP requests by normalized route and status.",
            ("method", "route", "status"),
            registry=self.registry,
        )
        self.http_duration = Histogram(
            "security_http_request_duration_seconds",
            "HTTP request duration by normalized route.",
            ("method", "route"),
            buckets=_DURATION_BUCKETS,
            registry=self.registry,
        )
        self.scrape_errors = Counter(
            "security_metrics_scrape_errors_total",
            "Metrics scrapes that could not refresh database gauges.",
            registry=self.registry,
        )
        self.http_rate_limited = Counter(
            "security_http_rate_limited_total",
            "HTTP requests rejected by the in-process rate limiter.",
            registry=self.registry,
        )
        self.retention_last_run = Gauge(
            "security_artifact_retention_last_run_timestamp_seconds",
            "Start time of the latest artifact retention pass, refreshed on scrape.",
            registry=self.registry,
        )
        self.retention_last_success = Gauge(
            "security_artifact_retention_last_success_timestamp_seconds",
            "Completion time of the latest successful artifact retention pass.",
            registry=self.registry,
        )
        self.retention_last_reported = Gauge(
            "security_artifact_retention_last_reported_artifacts",
            "Artifacts reported by the latest completed retention pass (would-delete for dry-run).",
            registry=self.registry,
        )
        self.retention_last_deleted_bytes = Gauge(
            "security_artifact_retention_last_deleted_bytes",
            "Artifact bytes reported by the latest completed retention pass.",
            registry=self.registry,
        )
        self.retention_last_failed = Gauge(
            "security_artifact_retention_last_failed_deletions",
            "Blob deletions that failed in the latest completed retention pass.",
            registry=self.registry,
        )
        self.retention_last_dry_run = Gauge(
            "security_artifact_retention_last_dry_run",
            "Whether the latest completed retention pass was a dry run (1/0).",
            registry=self.registry,
        )
        self.retention_last_run_failed = Gauge(
            "security_artifact_retention_last_run_failed",
            "Whether the latest completed retention pass failed without completing (1/0).",
            registry=self.registry,
        )

    def render(self) -> bytes:
        """Return the current exposition payload."""
        return generate_latest(self.registry)


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


async def refresh_retention_metrics(
    session: AsyncSession,
    metrics: ServiceMetrics,
) -> None:
    """Refresh artifact retention gauges for one scrape."""
    latest = await session.scalar(
        select(RetentionRun)
        .order_by(RetentionRun.started_at.desc(), RetentionRun.id.desc())
        .limit(1)
    )
    if latest is None:
        metrics.retention_last_run.set(0)
        metrics.retention_last_success.set(0)
        metrics.retention_last_reported.set(0)
        metrics.retention_last_deleted_bytes.set(0)
        metrics.retention_last_failed.set(0)
        metrics.retention_last_dry_run.set(0)
        metrics.retention_last_run_failed.set(0)
        return

    metrics.retention_last_run.set(_as_utc(latest.started_at).timestamp())
    last_success = await session.scalar(
        select(func.max(RetentionRun.finished_at)).where(RetentionRun.status == "succeeded")
    )
    metrics.retention_last_success.set(
        _as_utc(last_success).timestamp() if isinstance(last_success, datetime) else 0
    )
    completed = await session.scalar(
        select(RetentionRun)
        .where(RetentionRun.finished_at.is_not(None), RetentionRun.status != "locked")
        .order_by(RetentionRun.finished_at.desc(), RetentionRun.id.desc())
        .limit(1)
    )
    if completed is None:
        metrics.retention_last_reported.set(0)
        metrics.retention_last_deleted_bytes.set(0)
        metrics.retention_last_failed.set(0)
        metrics.retention_last_dry_run.set(0)
        metrics.retention_last_run_failed.set(0)
        return
    metrics.retention_last_reported.set(completed.deleted)
    metrics.retention_last_deleted_bytes.set(completed.deleted_bytes)
    metrics.retention_last_failed.set(completed.failed)
    metrics.retention_last_dry_run.set(1 if completed.dry_run else 0)
    metrics.retention_last_run_failed.set(1 if completed.status == "failed" else 0)


async def refresh_queue_metrics(
    session: AsyncSession,
    metrics: ServiceMetrics,
    *,
    now: datetime | None = None,
) -> None:
    """Refresh database-backed queue gauges for one scrape."""
    rows = (
        await session.execute(select(ScanJob.status, func.count()).group_by(ScanJob.status))
    ).all()
    counts = {str(status): int(count) for status, count in rows}
    for status in SCAN_STATUSES:
        metrics.queue_jobs.labels(status=status).set(counts.get(status, 0))

    oldest: datetime | None = await session.scalar(
        select(func.min(ScanJob.created_at)).where(ScanJob.status == STATUS_QUEUED)
    )
    if oldest is None:
        metrics.queue_oldest_seconds.set(0)
        return
    if oldest.tzinfo is None:
        oldest = oldest.replace(tzinfo=UTC)
    age = (now or datetime.now(UTC)) - oldest
    metrics.queue_oldest_seconds.set(max(0.0, age.total_seconds()))


def start_worker_metrics_server(
    *,
    address: str,
    port: int,
    metrics: ServiceMetrics,
) -> WSGIServer:
    """Start the worker's Prometheus exposition server on its own port."""
    server, _thread = start_http_server(port, addr=address, registry=metrics.registry)
    return server


__all__ = [
    "SCAN_STATUSES",
    "ServiceMetrics",
    "refresh_queue_metrics",
    "refresh_retention_metrics",
    "start_worker_metrics_server",
]
