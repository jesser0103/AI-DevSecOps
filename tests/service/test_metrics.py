"""Prometheus metrics tests: exposure, auth, labels, and worker collection."""

from __future__ import annotations

import urllib.request

import pytest

from security_py.service.config import ConfigurationError, ServiceSettings
from security_py.service.metrics import ServiceMetrics, start_worker_metrics_server
from tests.service.conftest import TEST_METRICS_TOKEN, TEST_SECRET, ServiceContext

METRICS_HEADERS = {"Authorization": f"Bearer {TEST_METRICS_TOKEN}"}


def _sample(service: ServiceContext, name: str, labels: dict[str, str]) -> float | None:
    registry = service.app.state.metrics.registry
    return registry.get_sample_value(name, labels)


async def test_metrics_requires_token_and_tracks_queue(
    service: ServiceContext,
    vulnerable_source,
) -> None:
    assert (await service.client.get("/metrics")).status_code == 401
    wrong = await service.client.get(
        "/metrics",
        headers={"Authorization": "Bearer wrong-token"},
    )
    assert wrong.status_code == 401

    initial = await service.client.get("/metrics", headers=METRICS_HEADERS)
    assert initial.status_code == 200
    assert "security_scan_queue_jobs" in initial.text
    baseline_queued = _sample(service, "security_scan_queue_jobs", {"status": "queued"}) or 0.0
    baseline_running = _sample(service, "security_scan_queue_jobs", {"status": "running"}) or 0.0
    baseline_succeeded = (
        _sample(service, "security_scan_queue_jobs", {"status": "succeeded"}) or 0.0
    )

    project = service.make_checkout({"app.py": vulnerable_source()})
    await service.create_repository(project)
    submitted = await service.submit_scan(idempotency_key="metrics-scan")
    assert submitted.status_code == 201

    queued = await service.client.get("/metrics", headers=METRICS_HEADERS)
    assert queued.status_code == 200
    assert _sample(service, "security_scan_queue_jobs", {"status": "queued"}) == baseline_queued + 1
    assert _sample(service, "security_scan_queue_jobs", {"status": "running"}) == baseline_running

    assert await service.run_worker() is True

    completed = await service.client.get("/metrics", headers=METRICS_HEADERS)
    assert completed.status_code == 200
    assert (
        _sample(service, "security_scan_queue_jobs", {"status": "succeeded"})
        == baseline_succeeded + 1
    )
    assert (
        _sample(
            service,
            "security_scan_submissions_total",
            {"tenant": service.tenant, "result": "created"},
        )
        == 1.0
    )
    assert _sample(service, "security_scan_attempts_total", {"outcome": "succeeded"}) == 1.0
    assert _sample(service, "security_scan_completions_total", {"decision": "BLOCK"}) == 1.0
    assert _sample(service, "security_scan_findings_total", {"severity": "CRITICAL"}) == 1.0
    assert (
        _sample(
            service,
            "security_evidence_verifications_total",
            {"source": "worker", "valid": "true"},
        )
        == 1.0
    )
    assert (
        _sample(
            service,
            "security_artifacts_stored_total",
            {"kind": "sarif", "backend": "filesystem"},
        )
        == 1.0
    )
    assert (
        _sample(
            service,
            "security_artifact_bytes_total",
            {"kind": "sarif", "backend": "filesystem"},
        )
        or 0.0
    ) > 0.0
    assert _sample(service, "security_scan_duration_seconds_count", {}) == 1.0


async def test_http_and_receipt_metrics(service: ServiceContext, vulnerable_source) -> None:
    project = service.make_checkout({"app.py": vulnerable_source()})
    await service.create_repository(project)
    created = await service.submit_scan(idempotency_key="http-metrics")
    assert created.status_code == 201
    duplicate = await service.submit_scan(idempotency_key="http-metrics")
    assert duplicate.status_code == 200

    scan_route = "/api/v1/tenants/{tenant}/repositories/{repository}/scans"
    assert (
        _sample(
            service,
            "security_http_requests_total",
            {"method": "POST", "route": scan_route, "status": "201"},
        )
        == 1.0
    )
    assert (
        _sample(
            service,
            "security_http_requests_total",
            {"method": "POST", "route": scan_route, "status": "200"},
        )
        == 1.0
    )
    assert (
        _sample(
            service,
            "security_scan_submissions_total",
            {"tenant": service.tenant, "result": "duplicate"},
        )
        == 1.0
    )
    assert (
        _sample(
            service,
            "security_http_requests_total",
            {"method": "GET", "route": "unmatched", "status": "404"},
        )
        is None
    )

    assert await service.run_worker() is True
    verified = await service.client.get(
        f"/api/v1/tenants/{service.tenant}/receipts/{created.json()['id']}/verify",
        headers=service.headers("dev-user"),
    )
    assert verified.status_code == 200
    assert (
        _sample(
            service,
            "security_evidence_verifications_total",
            {"source": "api", "valid": "true"},
        )
        == 1.0
    )


def test_metrics_settings_validation() -> None:
    with pytest.raises(ConfigurationError):
        ServiceSettings(
            database_url="sqlite+aiosqlite:///./metrics.db",
            jwt_secret=TEST_SECRET,
            metrics_token="too-short",
        ).validate()
    with pytest.raises(ConfigurationError):
        ServiceSettings(
            database_url="sqlite+aiosqlite:///./metrics.db",
            jwt_secret=TEST_SECRET,
            worker_metrics_port=0,
        ).validate()
    ServiceSettings(
        database_url="sqlite+aiosqlite:///./metrics.db",
        jwt_secret=TEST_SECRET,
        metrics_token="0123456789abcdef",
        worker_metrics_port=9101,
    ).validate()


def test_worker_metrics_server_exposes_registry() -> None:
    metrics = ServiceMetrics()
    metrics.scan_attempts.labels(outcome="succeeded").inc()
    server = start_worker_metrics_server(
        address="127.0.0.1",
        port=0,
        metrics=metrics,
    )
    try:
        with urllib.request.urlopen(
            f"http://127.0.0.1:{server.server_port}/metrics",
            timeout=5,
        ) as response:
            body = response.read().decode()
    finally:
        server.shutdown()
        server.server_close()
    assert 'security_scan_attempts_total{outcome="succeeded"} 1.0' in body
