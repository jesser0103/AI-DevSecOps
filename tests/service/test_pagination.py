"""Pagination coverage for every collection endpoint."""

from __future__ import annotations

import json

from tests.service.conftest import ServiceContext


async def test_repository_and_member_pagination(service: ServiceContext) -> None:
    project = service.make_checkout({"README.md": "demo\n"})
    await service.create_repository(project)
    await service.create_repository(project, slug="second")

    headers = service.headers("admin-user")
    first = await service.client.get(
        f"/api/v1/tenants/{service.tenant}/repositories?limit=1&offset=0",
        headers=headers,
    )
    assert first.status_code == 200
    page = first.json()
    assert page["total"] == 2
    assert page["limit"] == 1
    assert page["offset"] == 0
    assert page["has_more"] is True
    assert [repository["slug"] for repository in page["items"]] == ["demo"]

    second = await service.client.get(
        f"/api/v1/tenants/{service.tenant}/repositories?limit=1&offset=1",
        headers=headers,
    )
    assert second.status_code == 200
    assert second.json()["has_more"] is False
    assert [repository["slug"] for repository in second.json()["items"]] == ["second"]

    members = await service.client.get(
        f"/api/v1/tenants/{service.tenant}/members?limit=2&offset=0",
        headers=headers,
    )
    assert members.status_code == 200
    member_page = members.json()
    assert member_page["total"] == 4
    assert len(member_page["items"]) == 2
    assert member_page["has_more"] is True

    invalid = await service.client.get(
        f"/api/v1/tenants/{service.tenant}/members?limit=0",
        headers=headers,
    )
    assert invalid.status_code == 422


async def test_scan_and_finding_pagination(
    service: ServiceContext,
    vulnerable_source,
) -> None:
    project = service.make_checkout({"app.py": vulnerable_source()})
    await service.create_repository(project)
    for index, commit in enumerate(("a" * 40, "b" * 40), start=1):
        submitted = await service.submit_scan(
            commit_sha=commit,
            idempotency_key=f"page-{index}",
        )
        assert submitted.status_code in {200, 201}, submitted.text
        assert await service.run_worker() is True

    headers = service.headers("dev-user")
    scans = await service.client.get(
        f"/api/v1/tenants/{service.tenant}/scans?limit=1&offset=0",
        headers=headers,
    )
    assert scans.status_code == 200
    scan_page = scans.json()
    assert scan_page["total"] == 2
    assert len(scan_page["items"]) == 1
    assert scan_page["has_more"] is True

    second_scan = await service.client.get(
        f"/api/v1/tenants/{service.tenant}/scans?limit=1&offset=1",
        headers=headers,
    )
    assert second_scan.status_code == 200
    assert second_scan.json()["has_more"] is False
    assert second_scan.json()["items"][0]["id"] != scan_page["items"][0]["id"]

    findings = await service.client.get(
        f"/api/v1/tenants/{service.tenant}/findings?limit=1&offset=0",
        headers=headers,
    )
    assert findings.status_code == 200
    finding_page = findings.json()
    assert finding_page["total"] == 2
    assert len(finding_page["items"]) == 1
    assert finding_page["has_more"] is True

    second_findings = await service.client.get(
        f"/api/v1/tenants/{service.tenant}/findings?limit=1&offset=1",
        headers=headers,
    )
    assert second_findings.status_code == 200
    assert second_findings.json()["has_more"] is False
    assert second_findings.json()["items"][0]["id"] != finding_page["items"][0]["id"]


async def test_artifact_listing_pagination(
    service: ServiceContext,
    vulnerable_source,
) -> None:
    project = service.make_checkout({"app.py": vulnerable_source()})
    await service.create_repository(project)
    job = (await service.submit_scan(idempotency_key="artifact-page")).json()
    assert await service.run_worker() is True

    headers = {**service.headers("dev-user"), "Content-Type": "application/json"}
    sbom = json.dumps(
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "components": [{"type": "library", "name": "example", "version": "1.0.0"}],
        }
    ).encode()
    uploaded = await service.client.post(
        f"/api/v1/tenants/{service.tenant}/scans/{job['id']}/artifacts",
        content=sbom,
        headers=headers,
    )
    assert uploaded.status_code == 201, uploaded.text

    first = await service.client.get(
        f"/api/v1/tenants/{service.tenant}/scans/{job['id']}/artifacts?limit=1",
        headers=headers,
    )
    assert first.status_code == 200
    page = first.json()
    assert page["total"] == 2
    assert len(page["items"]) == 1
    assert page["has_more"] is True

    second = await service.client.get(
        f"/api/v1/tenants/{service.tenant}/scans/{job['id']}/artifacts?limit=1&offset=1",
        headers=headers,
    )
    assert second.status_code == 200
    assert second.json()["has_more"] is False
    assert [item["kind"] for item in page["items"] + second.json()["items"]] == [
        "sarif",
        "sbom",
    ]
