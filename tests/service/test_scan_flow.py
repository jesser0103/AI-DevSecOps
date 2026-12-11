"""End-to-end scan flow tests."""

from __future__ import annotations

import uuid

from sqlalchemy import func, select

from security_py.service.models import Evidence, Finding
from tests.service.conftest import ServiceContext


async def test_scan_end_to_end(service: ServiceContext, vulnerable_source) -> None:
    project = service.make_checkout({"app.py": vulnerable_source()})
    await service.create_repository(project)

    first = await service.submit_scan(idempotency_key="scan-1")
    assert first.status_code == 201, first.text
    job = first.json()
    assert job["status"] == "queued"
    assert job["repository"] == "demo"

    duplicate = await service.submit_scan(idempotency_key="scan-1")
    assert duplicate.status_code == 200
    assert duplicate.json()["id"] == job["id"]

    assert await service.run_worker() is True

    headers = service.headers("dev-user")
    detail = await service.client.get(
        f"/api/v1/tenants/{service.tenant}/scans/{job['id']}", headers=headers
    )
    assert detail.status_code == 200, detail.text
    detail_json = detail.json()
    assert detail_json["status"] == "succeeded"
    assert detail_json["attempts"] == 1
    assert detail_json["decision"] == "BLOCK"
    assert detail_json["evidence_verified"] is True

    findings_response = await service.client.get(
        f"/api/v1/tenants/{service.tenant}/findings",
        headers=headers,
    )
    assert findings_response.status_code == 200
    findings = findings_response.json()["items"]
    assert len(findings) == 1
    finding = findings[0]
    assert finding["rule_id"] == "AIDSO-LLM02-001"
    assert finding["severity"] == "CRITICAL"
    assert finding["commit_sha"] == job["commit_sha"]
    assert finding["receipt_id"] is not None
    assert finding["remediation_status"] == "open"

    receipt = await service.client.get(
        f"/api/v1/tenants/{service.tenant}/receipts/{job['id']}", headers=headers
    )
    assert receipt.status_code == 200
    payload = receipt.json()
    assert payload["schema_version"] == "scan-evidence/1.0"
    assert payload["decision"] == "BLOCK"
    assert payload["counts"]["CRITICAL"] == 1
    assert payload["model"]["name"] == "not-invoked"

    verification = await service.client.get(
        f"/api/v1/tenants/{service.tenant}/receipts/{job['id']}/verify",
        headers=headers,
    )
    assert verification.status_code == 200
    assert verification.json() == {"valid": True, "decision": "BLOCK", "errors": []}

    dashboard = await service.client.get(
        f"/api/v1/tenants/{service.tenant}/dashboard", headers=headers
    )
    assert dashboard.status_code == 200
    data = dashboard.json()
    assert data["repositories"][0]["blocking_findings"] == 1
    assert data["repositories"][0]["last_scan_commit"] == job["commit_sha"]
    assert data["evidence"] == {"verified": 1, "invalid": 0}
    assert data["llm_invocations"] == 0
    assert data["models"] == [
        {"name": "not-invoked", "digest": None, "policy_version": None, "scans": 1}
    ]
    assert data["model_drift"] is False
    assert data["blocking_findings"][0]["receipt_id"] is not None

    page = await service.client.get(f"/dashboard/{service.tenant}", headers=headers)
    assert page.status_code == 200
    assert "Open blocking findings" in page.text
    assert service.tenant in page.text

    fixed = await service.client.patch(
        f"/api/v1/tenants/{service.tenant}/findings/{finding['id']}",
        json={"remediation_status": "fixed"},
        headers=service.headers("reviewer-user"),
    )
    assert fixed.status_code == 200
    assert fixed.json()["remediation_status"] == "fixed"

    forbidden = await service.client.patch(
        f"/api/v1/tenants/{service.tenant}/findings/{finding['id']}",
        json={"remediation_status": "accepted"},
        headers=service.headers("dev-user"),
    )
    assert forbidden.status_code == 403


async def test_evidence_tampering_is_detected(service: ServiceContext, vulnerable_source) -> None:
    project = service.make_checkout({"app.py": vulnerable_source()})
    await service.create_repository(project)
    job = (await service.submit_scan()).json()
    await service.run_worker()

    async with service.session_factory() as session:
        evidence = await session.scalar(
            select(Evidence).where(Evidence.scan_job_id == uuid.UUID(job["id"]))
        )
        assert evidence is not None
        payload = dict(evidence.payload)
        payload["decision"] = "APPROVE"
        evidence.payload = payload
        evidence.decision = "APPROVE"
        await session.commit()

    response = await service.client.get(
        f"/api/v1/tenants/{service.tenant}/receipts/{job['id']}/verify",
        headers=service.headers("dev-user"),
    )
    assert response.status_code == 200
    result = response.json()
    assert result["valid"] is False
    assert result["errors"]


async def test_scan_of_clean_source_is_approved(
    service: ServiceContext,
) -> None:
    project = service.make_checkout(
        {"app.py": "def add(left: int, right: int) -> int:\n    return left + right\n"}
    )
    await service.create_repository(project, slug="clean")
    job = (await service.submit_scan(repository="clean", commit_sha="b" * 40)).json()
    await service.run_worker()

    detail = await service.client.get(
        f"/api/v1/tenants/{service.tenant}/scans/{job['id']}",
        headers=service.headers("dev-user"),
    )
    assert detail.json()["decision"] == "APPROVE"
    assert detail.json()["evidence_verified"] is True

    async with service.session_factory() as session:
        count = await session.scalar(
            select(func.count())
            .select_from(Finding)
            .where(Finding.scan_job_id == uuid.UUID(job["id"]))
        )
    assert count == 0
