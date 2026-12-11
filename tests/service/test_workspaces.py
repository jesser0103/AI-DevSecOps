"""Workspace cloning and sandbox isolation tests."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest
from sqlalchemy import select

from security_py.service import scan_cli
from security_py.service.config import ConfigurationError, ServiceSettings
from security_py.service.models import Repository, Tenant
from security_py.service.sandbox import (
    DockerSandbox,
    SandboxError,
    parse_scan_outcome,
)
from security_py.service.workspace import InvalidCloneUrlError, validate_clone_url
from tests.service.conftest import ServiceContext


def _git(repository: Path, *arguments: str) -> str:
    result = subprocess.run(
        ["git", *arguments],
        cwd=repository,
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout.strip()


def _make_git_checkout(root: Path, files: dict[str, str]) -> str:
    root.mkdir()
    _git(root, "init", "--quiet")
    _git(root, "config", "user.email", "service-tests@example.com")
    _git(root, "config", "user.name", "Service Tests")
    for name, content in files.items():
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    _git(root, "add", ".")
    _git(root, "commit", "--quiet", "-m", "initial")
    return _git(root, "rev-parse", "HEAD")


async def _create_clone_repository(
    service: ServiceContext,
    *,
    url: str,
    slug: str = "cloned",
) -> dict:
    response = await service.client.post(
        f"/api/v1/tenants/{service.tenant}/repositories",
        json={"slug": slug, "clone_url": url},
        headers=service.headers("admin-user"),
    )
    assert response.status_code == 201, response.text
    return response.json()


async def test_worker_clones_and_scans_commit(
    service: ServiceContext,
    vulnerable_source,
    tmp_path: Path,
) -> None:
    origin = tmp_path / "origin"
    commit = _make_git_checkout(origin, {"app.py": vulnerable_source()})
    await _create_clone_repository(service, url=origin.as_uri())

    job = (await service.submit_scan(repository="cloned", commit_sha=commit)).json()
    assert await service.run_worker() is True

    detail = await service.client.get(
        f"/api/v1/tenants/{service.tenant}/scans/{job['id']}",
        headers=service.headers("dev-user"),
    )
    assert detail.status_code == 200, detail.text
    assert detail.json()["status"] == "succeeded"
    assert detail.json()["decision"] == "BLOCK"
    assert detail.json()["evidence_verified"] is True

    # The temporary checkout is removed after the job.
    assert not list(service.settings.workspace_root.rglob("repo"))


async def test_failed_clone_is_cleaned_up(
    service: ServiceContext,
    tmp_path: Path,
) -> None:
    origin = tmp_path / "origin"
    _make_git_checkout(origin, {"app.py": "x = 1\n"})
    await _create_clone_repository(service, url=origin.as_uri())

    job = (await service.submit_scan(repository="cloned", commit_sha="f" * 40)).json()
    assert await service.run_worker() is True

    detail = await service.client.get(
        f"/api/v1/tenants/{service.tenant}/scans/{job['id']}",
        headers=service.headers("dev-user"),
    )
    assert detail.status_code == 200
    body = detail.json()
    assert body["status"] == "queued"
    assert body["attempts"] == 1
    assert body["error"] is not None
    assert "Git command failed" in body["error"]
    assert not list(service.settings.workspace_root.rglob("repo"))


async def test_repository_requires_one_source(service: ServiceContext) -> None:
    url = f"/api/v1/tenants/{service.tenant}/repositories"
    headers = service.headers("admin-user")

    neither = await service.client.post(url, json={"slug": "none"}, headers=headers)
    assert neither.status_code == 422

    both = await service.client.post(
        url,
        json={"slug": "both", "source_path": ".", "clone_url": "https://example.com/repo.git"},
        headers=headers,
    )
    assert both.status_code == 422


async def test_repository_rejects_embedded_credentials(service: ServiceContext) -> None:
    response = await service.client.post(
        f"/api/v1/tenants/{service.tenant}/repositories",
        json={
            "slug": "creds",
            "clone_url": "https://user:token@example.com/repo.git",
        },
        headers=service.headers("admin-user"),
    )
    assert response.status_code == 422


def test_clone_url_policy() -> None:
    assert validate_clone_url("https://example.com/org/repo.git") == (
        "https://example.com/org/repo.git"
    )
    assert validate_clone_url("git@example.com:org/repo.git") == "git@example.com:org/repo.git"
    with pytest.raises(InvalidCloneUrlError):
        validate_clone_url("http://example.com/repo.git")
    assert validate_clone_url("http://example.com/repo.git", allow_insecure=True)
    with pytest.raises(InvalidCloneUrlError):
        validate_clone_url("file:///tmp/repo")
    assert validate_clone_url("file:///tmp/repo", allow_local=True)
    with pytest.raises(InvalidCloneUrlError):
        validate_clone_url("--upload-pack=/bin/sh")
    with pytest.raises(InvalidCloneUrlError):
        validate_clone_url("https://example.com/repo.git?token=secret")


def test_docker_command_is_hardened(tmp_path: Path) -> None:
    settings = ServiceSettings(
        database_url="sqlite+aiosqlite:///:memory:",
        jwt_secret="x" * 32,
        scan_root=tmp_path,
        sandbox_backend="docker",
        sandbox_image="registry.example/aida-scanner@sha256:" + "a" * 64,
    )
    settings.validate()
    command = DockerSandbox(settings).command(tmp_path, name="aida-test")
    joined = " ".join(command)

    assert command[:3] == ["docker", "run", "--rm"]
    assert "--network none" in joined
    assert "--read-only" in command
    assert "--cap-drop ALL" in joined
    assert "--security-opt no-new-privileges" in joined
    assert "--pull never" in joined
    assert f"{tmp_path}:/workspace:ro" in command
    assert "security_py.service.scan_cli" in command
    assert settings.sandbox_image in command


def test_docker_backend_requires_image(tmp_path: Path) -> None:
    settings = ServiceSettings(
        database_url="sqlite+aiosqlite:///:memory:",
        jwt_secret="x" * 32,
        scan_root=tmp_path,
        sandbox_backend="docker",
    )
    with pytest.raises(ConfigurationError):
        settings.validate()


def test_parse_scan_outcome_recomputes_decision() -> None:
    payload = {
        "files_scanned": 1,
        "findings": [
            {
                "rule_id": "LLM02-001",
                "severity": "HIGH",
                "category": "LLM02",
                "title": "Use of eval()",
                "message": "Arbitrary code execution",
                "file": "app.py",
                "line": 2,
                "remediation": "Use ast.literal_eval",
                "fingerprint": "f" * 64,
                "status": "open",
            }
        ],
        "sarif": {"version": "2.1.0", "runs": []},
        "source_tree_digest": "sha256:" + "1" * 64,
        "decision": "APPROVE",
        "counts": {"HIGH": 0},
        "scan_duration_ms": 12.0,
    }
    outcome = parse_scan_outcome(payload)
    assert outcome.decision == "BLOCK"
    assert outcome.counts["HIGH"] == 1

    with pytest.raises(SandboxError):
        parse_scan_outcome({"findings": "not-a-list"})


def test_scan_cli_emits_json(tmp_path: Path, vulnerable_source, capsys) -> None:
    (tmp_path / "app.py").write_text(vulnerable_source(), encoding="utf-8")

    assert scan_cli.main(["--root", str(tmp_path)]) == 0
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert payload["decision"] == "BLOCK"
    assert payload["findings"][0]["severity"] == "CRITICAL"
    assert payload["sarif"]["version"] == "2.1.0"


async def test_repository_clone_url_is_stored(service: ServiceContext, tmp_path: Path) -> None:
    origin = tmp_path / "origin"
    _make_git_checkout(origin, {"app.py": "x = 1\n"})
    await _create_clone_repository(service, url=origin.as_uri())

    async with service.session_factory() as session:
        tenant = await session.scalar(select(Tenant).where(Tenant.slug == service.tenant))
        assert tenant is not None
        repository = await session.scalar(
            select(Repository).where(
                Repository.tenant_id == tenant.id,
                Repository.slug == "cloned",
            )
        )
    assert repository is not None
    assert repository.clone_url == origin.as_uri()
    assert repository.source_path is None
