"""Dashboard model-usage and drift aggregation tests."""

from __future__ import annotations

import uuid

from sqlalchemy import select

from security_py.receipts.receipt import compute_receipt_digest
from security_py.service.models import Evidence
from tests.service.conftest import ServiceContext


async def _set_model(
    service: ServiceContext,
    job_id: str,
    *,
    name: str,
    digest: str,
) -> None:
    async with service.session_factory() as session:
        evidence = await session.scalar(
            select(Evidence).where(Evidence.scan_job_id == uuid.UUID(job_id))
        )
        assert evidence is not None
        payload = dict(evidence.payload)
        payload["model"] = {
            "name": name,
            "digest": digest,
            "policy_version": None,
        }
        payload["receipt_digest"] = compute_receipt_digest(payload)
        evidence.payload = payload
        await session.commit()


async def test_dashboard_reports_model_drift(service: ServiceContext, vulnerable_source) -> None:
    project = service.make_checkout({"app.py": vulnerable_source()})
    await service.create_repository(project)

    first = (await service.submit_scan(commit_sha="a" * 40)).json()
    await service.run_worker()
    second = (await service.submit_scan(commit_sha="b" * 40)).json()
    await service.run_worker()

    await _set_model(service, first["id"], name="deepseek-r1", digest="sha256:" + "1" * 64)
    await _set_model(service, second["id"], name="deepseek-r1", digest="sha256:" + "2" * 64)

    response = await service.client.get(
        f"/api/v1/tenants/{service.tenant}/dashboard",
        headers=service.headers("security-user"),
    )
    assert response.status_code == 200, response.text
    data = response.json()
    assert data["llm_invocations"] == 2
    assert data["model_drift"] is True
    assert data["models"] == [
        {
            "name": "deepseek-r1",
            "digest": "sha256:" + "1" * 64,
            "policy_version": None,
            "scans": 1,
        },
        {
            "name": "deepseek-r1",
            "digest": "sha256:" + "2" * 64,
            "policy_version": None,
            "scans": 1,
        },
    ]
    assert data["evidence"] == {"verified": 2, "invalid": 0}

    page = await service.client.get(
        f"/dashboard/{service.tenant}",
        headers=service.headers("security-user"),
    )
    assert page.status_code == 200
    assert "detected" in page.text
    assert "deepseek-r1" in page.text
