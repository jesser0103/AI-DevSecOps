"""Artifact storage and download tests."""

from __future__ import annotations

import json
import uuid

import pytest
from sqlalchemy import select

from security_py.service.artifacts import (
    ArtifactError,
    FilesystemArtifactStore,
    artifact_storage_key,
    create_artifact_store,
    digest_bytes,
)
from security_py.service.config import ConfigurationError, ServiceSettings
from security_py.service.models import Artifact
from tests.service.conftest import ServiceContext


async def _succeeded_scan(service: ServiceContext, vulnerable_source) -> tuple[dict, str]:
    project = service.make_checkout({"app.py": vulnerable_source()})
    await service.create_repository(project)
    job = (await service.submit_scan()).json()
    assert await service.run_worker() is True
    return job, project.name


async def test_worker_stores_sarif_artifact(
    service: ServiceContext,
    vulnerable_source,
) -> None:
    job, _ = await _succeeded_scan(service, vulnerable_source)
    headers = service.headers("dev-user")

    listing = await service.client.get(
        f"/api/v1/tenants/{service.tenant}/scans/{job['id']}/artifacts",
        headers=headers,
    )
    assert listing.status_code == 200, listing.text
    artifacts = listing.json()["items"]
    assert len(artifacts) == 1
    artifact = artifacts[0]
    assert artifact["kind"] == "sarif"
    assert artifact["media_type"] == "application/sarif+json"
    assert artifact["repository"] == "demo"
    assert artifact["commit_sha"] == job["commit_sha"]
    assert artifact["digest"].startswith("sha256:")
    assert artifact["size_bytes"] > 0
    assert artifact["download_url"].endswith(f"/artifacts/{artifact['id']}")

    download = await service.client.get(artifact["download_url"], headers=headers)
    assert download.status_code == 200, download.text
    assert download.headers["content-type"] == "application/sarif+json"
    assert download.headers["x-content-digest"] == artifact["digest"]
    assert download.headers["etag"].strip('"') == artifact["digest"].removeprefix("sha256:")
    assert digest_bytes(download.content) == artifact["digest"]
    assert "runs" in json.loads(download.content)

    receipt = await service.client.get(
        f"/api/v1/tenants/{service.tenant}/receipts/{job['id']}",
        headers=headers,
    )
    assert receipt.status_code == 200
    payload = receipt.json()
    assert payload["artifacts"] == [
        {
            "kind": "sarif",
            "media_type": "application/sarif+json",
            "digest": artifact["digest"],
            "size_bytes": artifact["size_bytes"],
        }
    ]
    assert payload["sarif_digest"] == artifact["digest"]

    verification = await service.client.get(
        f"/api/v1/tenants/{service.tenant}/receipts/{job['id']}/verify",
        headers=headers,
    )
    assert verification.json()["valid"] is True


async def test_sbom_upload_and_download(
    service: ServiceContext,
    vulnerable_source,
) -> None:
    job, _ = await _succeeded_scan(service, vulnerable_source)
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
    artifact = uploaded.json()
    assert artifact["kind"] == "sbom"
    assert artifact["digest"] == digest_bytes(sbom)
    assert artifact["size_bytes"] == len(sbom)

    download = await service.client.get(artifact["download_url"], headers=headers)
    assert download.status_code == 200
    assert download.content == sbom

    listing = await service.client.get(
        f"/api/v1/tenants/{service.tenant}/scans/{job['id']}/artifacts",
        headers=service.headers("reviewer-user"),
    )
    assert [item["kind"] for item in listing.json()["items"]] == ["sarif", "sbom"]

    duplicate = await service.client.post(
        f"/api/v1/tenants/{service.tenant}/scans/{job['id']}/artifacts",
        content=sbom,
        headers=headers,
    )
    assert duplicate.status_code == 409


async def test_artifact_tenant_isolation(service: ServiceContext, vulnerable_source) -> None:
    job, _ = await _succeeded_scan(service, vulnerable_source)
    artifact = (
        await service.client.get(
            f"/api/v1/tenants/{service.tenant}/scans/{job['id']}/artifacts",
            headers=service.headers("dev-user"),
        )
    ).json()["items"][0]

    other_headers = service.headers("other-admin")
    listing = await service.client.get(
        f"/api/v1/tenants/{service.other_tenant}/scans/{job['id']}/artifacts",
        headers=other_headers,
    )
    assert listing.status_code == 404

    download = await service.client.get(
        f"/api/v1/tenants/{service.other_tenant}/artifacts/{artifact['id']}",
        headers=other_headers,
    )
    assert download.status_code == 404


async def test_artifact_upload_validation(service: ServiceContext, vulnerable_source) -> None:
    job, _ = await _succeeded_scan(service, vulnerable_source)
    url = f"/api/v1/tenants/{service.tenant}/scans/{job['id']}/artifacts"
    headers = service.headers("dev-user")

    wrong_type = await service.client.post(
        url,
        content=b"{}",
        headers={**headers, "Content-Type": "application/octet-stream"},
    )
    assert wrong_type.status_code == 415

    invalid_json = await service.client.post(
        url,
        content=b"{not json",
        headers={**headers, "Content-Type": "application/json"},
    )
    assert invalid_json.status_code == 422

    too_large = await service.client.post(
        url,
        content=b'{"data":"' + b"x" * service.settings.max_artifact_bytes + b'"}',
        headers={**headers, "Content-Type": "application/json"},
    )
    assert too_large.status_code == 413


async def test_tampered_artifact_is_rejected(service: ServiceContext, vulnerable_source) -> None:
    job, _ = await _succeeded_scan(service, vulnerable_source)
    headers = service.headers("dev-user")
    artifact = (
        await service.client.get(
            f"/api/v1/tenants/{service.tenant}/scans/{job['id']}/artifacts",
            headers=headers,
        )
    ).json()["items"][0]

    async with service.session_factory() as session:
        row = await session.scalar(select(Artifact).where(Artifact.id == uuid.UUID(artifact["id"])))
        assert row is not None
        storage_key = row.storage_key

    target = service.settings.artifact_root / storage_key
    target.write_bytes(b"tampered")

    download = await service.client.get(artifact["download_url"], headers=headers)
    assert download.status_code == 500
    assert "digest verification" in download.json()["detail"]


async def test_filesystem_store_roundtrip_and_confinement(tmp_path) -> None:
    store = FilesystemArtifactStore(tmp_path / "artifacts")
    key = "tenants/t/repositories/r/scans/j/sarif/" + "a" * 64 + ".sarif.json"

    await store.put(key, b"payload", media_type="application/json")
    assert await store.get(key) == b"payload"
    await store.delete(key)

    with pytest.raises(ArtifactError):
        await store.get("../escape")
    with pytest.raises(ArtifactError):
        await store.get("/absolute")


def test_storage_key_rejects_unsafe_values() -> None:
    with pytest.raises(ArtifactError):
        artifact_storage_key(
            tenant_id="t",
            repository_id="r",
            scan_job_id="j",
            kind="exe",
            digest="sha256:" + "a" * 64,
        )
    with pytest.raises(ArtifactError):
        artifact_storage_key(
            tenant_id="t",
            repository_id="r",
            scan_job_id="j",
            kind="sarif",
            digest="sha256:nothex",
        )


def test_s3_backend_requires_bucket(tmp_path) -> None:
    settings = ServiceSettings(
        database_url="sqlite+aiosqlite:///:memory:",
        jwt_secret="x" * 32,
        scan_root=tmp_path,
        artifact_backend="s3",
    )
    with pytest.raises(ConfigurationError):
        settings.validate()


def test_filesystem_backend_is_default(tmp_path) -> None:
    settings = ServiceSettings(
        database_url="sqlite+aiosqlite:///:memory:",
        jwt_secret="x" * 32,
        scan_root=tmp_path,
        artifact_root=tmp_path / "artifacts",
    )
    settings.validate()
    store = create_artifact_store(settings)
    assert isinstance(store, FilesystemArtifactStore)
    assert store.root == (tmp_path / "artifacts").resolve()
