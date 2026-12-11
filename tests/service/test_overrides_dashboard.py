"""Override lifecycle and dashboard aggregation tests."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from tests.service.conftest import ServiceContext


async def _first_finding(service: ServiceContext) -> dict:
    response = await service.client.get(
        f"/api/v1/tenants/{service.tenant}/findings",
        headers=service.headers("dev-user"),
    )
    assert response.status_code == 200
    findings = response.json()["items"]
    assert findings
    return findings[0]


async def test_override_lifecycle_changes_the_decision(
    service: ServiceContext, vulnerable_source
) -> None:
    project = service.make_checkout({"app.py": vulnerable_source()})
    await service.create_repository(project)

    first_job = (await service.submit_scan(commit_sha="a" * 40)).json()
    await service.run_worker()
    finding = await _first_finding(service)
    assert finding["status"] == "open"

    # Developers may read overrides but not grant them.
    denied = await service.client.post(
        f"/api/v1/tenants/{service.tenant}/overrides",
        json={
            "rule_id": finding["rule_id"],
            "owner": "dev-user",
            "reason": "temporary",
            "ticket": "SEC-1",
            "expires_at": (datetime.now(UTC) + timedelta(days=1)).isoformat(),
        },
        headers=service.headers("dev-user"),
    )
    assert denied.status_code == 403

    expired = await service.client.post(
        f"/api/v1/tenants/{service.tenant}/overrides",
        json={
            "rule_id": finding["rule_id"],
            "owner": "reviewer-user",
            "reason": "temporary",
            "ticket": "SEC-1",
            "expires_at": (datetime.now(UTC) - timedelta(days=1)).isoformat(),
        },
        headers=service.headers("reviewer-user"),
    )
    assert expired.status_code == 422

    created = await service.client.post(
        f"/api/v1/tenants/{service.tenant}/overrides",
        json={
            "rule_id": finding["rule_id"],
            "file_pattern": "*",
            "owner": "reviewer-user",
            "reason": "accepted risk while the parser is replaced",
            "ticket": "SEC-42",
            "expires_at": (datetime.now(UTC) + timedelta(days=2)).isoformat(),
        },
        headers=service.headers("reviewer-user"),
    )
    assert created.status_code == 201, created.text
    override = created.json()
    assert override["created_by"] == "reviewer-user"
    assert override["repository"] is None

    second_job = (await service.submit_scan(commit_sha="b" * 40)).json()
    assert second_job["id"] != first_job["id"]
    await service.run_worker()

    second_detail = await service.client.get(
        f"/api/v1/tenants/{service.tenant}/scans/{second_job['id']}",
        headers=service.headers("dev-user"),
    )
    assert second_detail.json()["decision"] == "APPROVE"
    assert second_detail.json()["evidence_verified"] is True

    findings = await service.client.get(
        f"/api/v1/tenants/{service.tenant}/findings?status=suppressed",
        headers=service.headers("dev-user"),
    )
    assert findings.status_code == 200
    suppressed = findings.json()["items"]
    assert len(suppressed) == 1
    assert suppressed[0]["status"] == "suppressed"

    receipt = (
        await service.client.get(
            f"/api/v1/tenants/{service.tenant}/receipts/{second_job['id']}",
            headers=service.headers("dev-user"),
        )
    ).json()
    assert receipt["decision"] == "APPROVE"
    assert len(receipt["overrides"]) == 1
    assert receipt["overrides"][0]["ticket"] == "SEC-42"

    dashboard = (
        await service.client.get(
            f"/api/v1/tenants/{service.tenant}/dashboard",
            headers=service.headers("dev-user"),
        )
    ).json()
    risk = dashboard["repositories"][0]
    assert risk["blocking_findings"] == 0
    assert risk["suppressed_findings"] == 1
    assert len(dashboard["expiring_overrides"]) == 1

    revoked = await service.client.post(
        f"/api/v1/tenants/{service.tenant}/overrides/{override['id']}/revoke",
        headers=service.headers("reviewer-user"),
    )
    assert revoked.status_code == 200
    assert revoked.json()["revoked_at"] is not None

    third_job = (await service.submit_scan(commit_sha="c" * 40)).json()
    await service.run_worker()
    third_detail = (
        await service.client.get(
            f"/api/v1/tenants/{service.tenant}/scans/{third_job['id']}",
            headers=service.headers("dev-user"),
        )
    ).json()
    assert third_detail["decision"] == "BLOCK"


async def test_override_list_and_tenant_scoping(service: ServiceContext, vulnerable_source) -> None:
    project = service.make_checkout({"app.py": vulnerable_source()})
    await service.create_repository(project)

    response = await service.client.post(
        f"/api/v1/tenants/{service.tenant}/overrides",
        json={
            "rule_id": "AIDSO-LLM02-001",
            "owner": "reviewer-user",
            "reason": "test",
            "ticket": "SEC-7",
            "expires_at": (datetime.now(UTC) + timedelta(days=3)).isoformat(),
        },
        headers=service.headers("reviewer-user"),
    )
    assert response.status_code == 201

    own = await service.client.get(
        f"/api/v1/tenants/{service.tenant}/overrides",
        headers=service.headers("reviewer-user"),
    )
    assert own.status_code == 200
    assert len(own.json()["items"]) == 1

    other = await service.client.get(
        f"/api/v1/tenants/{service.other_tenant}/overrides",
        headers=service.headers("reviewer-user"),
    )
    assert other.status_code == 404
