"""Model metadata, local Layer 4 execution, and drift tests."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from security_py.receipts.receipt import compute_receipt_digest
from security_py.service import llm
from security_py.service.config import ServiceSettings
from security_py.service.evidence import build_scan_evidence, verify_scan_evidence
from security_py.service.llm import (
    AIAuditSummary,
    ModelMetadata,
    model_from_ollama_tags,
    normalize_digest,
)
from tests.service.conftest import ServiceContext


async def _receipt(service: ServiceContext, job_id: str) -> dict:
    response = await service.client.get(
        f"/api/v1/tenants/{service.tenant}/receipts/{job_id}",
        headers=service.headers("security-user"),
    )
    assert response.status_code == 200, response.text
    return response.json()


async def test_scan_records_declared_model_metadata(
    service: ServiceContext,
    vulnerable_source,
) -> None:
    project = service.make_checkout({"app.py": vulnerable_source()})
    await service.create_repository(project)

    response = await service.submit_scan(
        model={
            "name": "deepseek-r1:14b",
            "digest": "a" * 64,
            "policy_version": "prompt-policy/2026-01",
            "provider": "ollama",
            "family": "qwen2",
            "parameter_size": "14B",
            "quantization": "Q4_K_M",
        }
    )
    assert response.status_code == 201, response.text
    job = response.json()
    assert await service.run_worker() is True

    payload = await _receipt(service, job["id"])
    assert payload["model"] == {
        "name": "deepseek-r1:14b",
        "digest": "sha256:" + "a" * 64,
        "policy_version": "prompt-policy/2026-01",
        "provider": "ollama",
        "family": "qwen2",
        "parameter_size": "14B",
        "quantization": "Q4_K_M",
    }
    assert payload["ai"] == {
        "source": "pipeline",
        "status": "declared",
        "files_analyzed": 0,
        "invocations": 0,
        "responses": 0,
        "skipped_files": 0,
        "max_confidence": None,
    }
    assert "ai" in payload["scanner"]["layers"]

    verification = await service.client.get(
        f"/api/v1/tenants/{service.tenant}/receipts/{job['id']}/verify",
        headers=service.headers("security-user"),
    )
    assert verification.status_code == 200
    assert verification.json()["valid"] is True

    dashboard = await service.client.get(
        f"/api/v1/tenants/{service.tenant}/dashboard",
        headers=service.headers("security-user"),
    )
    data = dashboard.json()
    assert data["llm_invocations"] == 1
    assert data["model_drift"] is False
    assert data["models"] == [
        {
            "name": "deepseek-r1:14b",
            "digest": "sha256:" + "a" * 64,
            "policy_version": "prompt-policy/2026-01",
            "scans": 1,
        }
    ]


async def test_model_metadata_validation(service: ServiceContext) -> None:
    project = service.make_checkout({"app.py": "x = 1\n"})
    await service.create_repository(project)

    bad_digest = await service.submit_scan(
        model={"name": "deepseek-r1", "digest": "sha256:not-a-digest"}
    )
    assert bad_digest.status_code == 422

    not_invoked_with_digest = await service.submit_scan(
        model={"name": "not-invoked", "digest": "sha256:" + "b" * 64}
    )
    assert not_invoked_with_digest.status_code == 422

    unknown_field = await service.submit_scan(
        model={"name": "deepseek-r1", "prompt": "do not store prompts"}
    )
    assert unknown_field.status_code == 422


async def test_same_commit_different_models_create_separate_jobs(
    service: ServiceContext,
) -> None:
    project = service.make_checkout({"app.py": "x = 1\n"})
    await service.create_repository(project)
    first_model = {"name": "deepseek-r1", "digest": "sha256:" + "1" * 64}
    second_model = {"name": "deepseek-r1", "digest": "sha256:" + "2" * 64}

    first = await service.submit_scan(model=first_model)
    second = await service.submit_scan(model=second_model)
    duplicate = await service.submit_scan(model=first_model)

    assert first.status_code == 201
    assert second.status_code == 201
    assert duplicate.status_code == 200
    assert duplicate.json()["id"] == first.json()["id"]
    assert second.json()["id"] != first.json()["id"]

    assert await service.run_worker(times=2) is True

    dashboard = await service.client.get(
        f"/api/v1/tenants/{service.tenant}/dashboard",
        headers=service.headers("security-user"),
    )
    data = dashboard.json()
    assert data["llm_invocations"] == 2
    assert data["model_drift"] is True
    assert [model["digest"] for model in data["models"]] == [
        "sha256:" + "1" * 64,
        "sha256:" + "2" * 64,
    ]


async def test_policy_version_participates_in_drift(service: ServiceContext) -> None:
    project = service.make_checkout({"app.py": "x = 1\n"})
    await service.create_repository(project)
    base = {"name": "deepseek-r1", "digest": "sha256:" + "3" * 64}

    await service.submit_scan(model={**base, "policy_version": "policy-v1"})
    await service.submit_scan(model={**base, "policy_version": "policy-v2"})
    assert await service.run_worker(times=2) is True

    dashboard = await service.client.get(
        f"/api/v1/tenants/{service.tenant}/dashboard",
        headers=service.headers("security-user"),
    )
    data = dashboard.json()
    assert data["model_drift"] is True
    assert [model["policy_version"] for model in data["models"]] == [
        "policy-v1",
        "policy-v2",
    ]


def test_evidence_rejects_invalid_model_block() -> None:
    payload = build_scan_evidence(
        tenant_id="tenant",
        repository="repo",
        commit_sha="a" * 40,
        scan_job_id="job",
        source_tree_digest="sha256:" + "0" * 64,
        findings=[],
        sarif={"version": "2.1.0", "runs": []},
        overrides=[],
        scanner_version="1.0.0",
        model={
            "name": "deepseek-r1",
            "digest": "sha256:" + "4" * 64,
            "policy_version": "p1",
        },
        ai=AIAuditSummary(
            source="pipeline",
            status="declared",
            invocations=0,
        ).as_evidence(),
    )
    assert verify_scan_evidence(payload).valid is True

    broken = dict(payload)
    broken["model"] = dict(payload["model"], digest="sha256:broken")
    broken["receipt_digest"] = compute_receipt_digest(broken)
    result = verify_scan_evidence(broken)
    assert result.valid is False
    assert any("model.digest" in error for error in result.errors)

    with pytest.raises(ValueError):
        build_scan_evidence(
            tenant_id="tenant",
            repository="repo",
            commit_sha="a" * 40,
            scan_job_id="job",
            source_tree_digest="sha256:" + "0" * 64,
            findings=[],
            sarif={"version": "2.1.0", "runs": []},
            overrides=[],
            scanner_version="1.0.0",
            model={"name": "not-invoked", "digest": "sha256:" + "4" * 64},
        )


def test_ollama_tags_metadata() -> None:
    payload = {
        "models": [
            {
                "name": "deepseek-r1:14b",
                "digest": "a" * 64,
                "details": {
                    "family": "qwen2",
                    "parameter_size": "14B",
                    "quantization_level": "Q4_K_M",
                },
            }
        ]
    }
    metadata = model_from_ollama_tags(
        payload,
        requested_model="deepseek-r1:14b",
        policy_version="p1",
    )
    assert metadata is not None
    assert metadata.name == "deepseek-r1:14b"
    assert metadata.digest == "sha256:" + "a" * 64
    assert metadata.provider == "ollama"
    assert metadata.family == "qwen2"
    assert metadata.parameter_size == "14B"
    assert metadata.quantization == "Q4_K_M"

    default_tag = model_from_ollama_tags(
        {"models": [{"name": "llama3:latest", "digest": "b" * 64, "details": {}}]},
        requested_model="llama3",
        policy_version=None,
    )
    assert default_tag is not None
    assert default_tag.name == "llama3:latest"

    assert model_from_ollama_tags({"models": []}, requested_model="x", policy_version=None) is None


def test_model_metadata_normalization() -> None:
    assert normalize_digest("a" * 64) == "sha256:" + "a" * 64
    assert normalize_digest("SHA256:" + "A" * 64) == "sha256:" + "a" * 64
    with pytest.raises(ValueError):
        normalize_digest("md5:abc")

    model = ModelMetadata.from_mapping({"name": "deepseek-r1", "digest": "a" * 64})
    assert model.digest == "sha256:" + "a" * 64
    with pytest.raises(ValueError):
        ModelMetadata.from_mapping({"name": "not-invoked", "digest": "a" * 64})


async def test_local_model_audit_records_metadata(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    settings = ServiceSettings(
        database_url="sqlite+aiosqlite:///:memory:",
        jwt_secret="x" * 40,
        scan_root=tmp_path,
        llm_enabled=True,
        llm_model="fake:1b",
        llm_max_files=5,
    )
    settings.validate()

    monkeypatch.setattr(
        llm,
        "fetch_ollama_model",
        lambda _settings: ModelMetadata(
            name="fake:1b",
            digest="sha256:" + "f" * 64,
            provider="ollama",
        ),
    )

    class FakeClient:
        def __init__(self, **kwargs: object) -> None:
            self.kwargs = kwargs

    class FakeAuditor:
        def __init__(self, ollama_client: object = None) -> None:
            self.llm_available = True
            self.closed = False

        def audit(self, code: str, violations: list, context: object) -> SimpleNamespace:
            return SimpleNamespace(llm_response=SimpleNamespace(), confidence=0.91)

        def close(self) -> None:
            self.closed = True

    monkeypatch.setattr(llm, "OllamaClient", FakeClient)
    monkeypatch.setattr(llm, "AIAuditor", FakeAuditor)

    resolved = await llm.resolve_scan_model(root=tmp_path, settings=settings)
    assert resolved.model.name == "fake:1b"
    assert resolved.model.digest == "sha256:" + "f" * 64
    assert resolved.ai.source == "worker"
    assert resolved.ai.status == "completed"
    assert resolved.ai.invocations == 1
    assert resolved.ai.responses == 1
    assert resolved.ai.max_confidence == pytest.approx(0.91)

    disabled = ServiceSettings(
        database_url="sqlite+aiosqlite:///:memory:",
        jwt_secret="x" * 40,
        scan_root=tmp_path,
    )
    resolved = await llm.resolve_scan_model(root=tmp_path, settings=disabled)
    assert resolved.model.name == "not-invoked"
    assert resolved.ai.status == "not-invoked"
