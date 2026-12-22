"""Tests for automated post-publication image digest promotion."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx
import pytest
import yaml

from scripts import promote_image_digest as promoter
from security_py.receipts.image import create_image_security_receipt

REPO = Path(__file__).resolve().parents[1]
OLD_DIGEST = "sha256:" + ("1" * 64)
NEW_DIGEST = "sha256:" + ("2" * 64)
NEXT_DIGEST = "sha256:" + ("3" * 64)
COMMIT_SHA = "a" * 40
WORKFLOW_REF = promoter.DEFAULT_WORKFLOW_REF


def _copy_overlays(tmp_path: Path, initial_digest: str = OLD_DIGEST) -> tuple[Path, Path]:
    repo_root = tmp_path / "repo"
    overlays_root = repo_root / "deploy" / "kubernetes" / "overlays"
    for env, extra in (
        ("dev", "# dev comment\n"),
        ("staging", ""),
        ("production", ""),
    ):
        overlay_dir = overlays_root / env
        overlay_dir.mkdir(parents=True, exist_ok=True)
        (overlay_dir / "kustomization.yaml").write_text(
            f"{extra}apiVersion: kustomize.config.k8s.io/v1beta1\n"
            f"kind: Kustomization\n"
            f"namespace: ai-devsecops-{env}\n"
            f"images:\n"
            f"  - name: {promoter.DEFAULT_IMAGE_NAME}\n"
            f"    newName: {promoter.DEFAULT_IMAGE_NAME}\n"
            f"    digest: {initial_digest}\n",
            encoding="utf-8",
        )
    return repo_root, overlays_root


def _fake_github_transport(state: dict[str, Any]) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if request.method == "GET" and path == "/repos/jesser0103/AI-DevSecOps/pulls":
            state["requests"].append(("GET", path, dict(request.url.params)))
            pulls = [
                pr
                for pr in state["pulls"]
                if request.url.params.get("state", "all") in ("all", pr["state"])
            ]
            return httpx.Response(200, json=pulls)

        if request.method == "POST" and path == "/repos/jesser0103/AI-DevSecOps/pulls":
            payload = json.loads(request.content.decode("utf-8"))
            state["requests"].append(("POST", path, payload))
            number = state["next_number"]
            state["next_number"] += 1
            created = {
                "number": number,
                "state": "open",
                "title": payload["title"],
                "body": payload["body"],
                "html_url": f"https://github.com/jesser0103/AI-DevSecOps/pull/{number}",
                "head": {"ref": payload["head"]},
                "base": {"ref": payload["base"]},
            }
            state["pulls"].insert(0, created)
            return httpx.Response(201, json=created)

        if (
            request.method == "POST"
            and path == "/repos/jesser0103/AI-DevSecOps/actions/workflows/ci.yml/dispatches"
        ):
            payload = json.loads(request.content.decode("utf-8"))
            state["requests"].append(("POST", path, payload))
            if state.get("dispatch_failures", 0) > 0:
                state["dispatch_failures"] -= 1
                return httpx.Response(
                    403, json={"message": "Resource not accessible by integration"}
                )
            state.setdefault("dispatches", []).append(payload["ref"])
            return httpx.Response(204)

        if request.method == "PATCH" and path.startswith("/repos/jesser0103/AI-DevSecOps/pulls/"):
            number = int(path.rsplit("/", 1)[-1])
            payload = json.loads(request.content.decode("utf-8"))
            state["requests"].append(("PATCH", path, payload))
            for pr in state["pulls"]:
                if pr["number"] == number:
                    pr["title"] = payload["title"]
                    pr["body"] = payload["body"]
                    return httpx.Response(200, json=pr)
            return httpx.Response(404, json={"message": "Not Found"})

        return httpx.Response(404, json={"message": f"Unhandled {request.method} {path}"})

    return httpx.MockTransport(handler)


def _client(state: dict[str, Any]) -> promoter.GitHubPullRequestClient:
    return promoter.GitHubPullRequestClient(
        repo_slug="jesser0103/AI-DevSecOps",
        token="synthetic-token-for-mock-transport",
        transport=_fake_github_transport(state),
    )


def _write_verified_evidence(
    tmp_path: Path,
    *,
    image_ref: str,
    commit_sha: str = COMMIT_SHA,
    decision: str = "APPROVE",
) -> tuple[Path, Path, Path]:
    sbom = tmp_path / "sbom.cdx.json"
    sbom.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5"}), encoding="utf-8")
    provenance = tmp_path / "provenance.json"
    provenance.write_text(
        json.dumps(
            {
                "buildType": "https://mobyproject.org/buildkit@v1",
                "builder": {"id": "https://github.com/jesser0103/AI-DevSecOps/actions/runs/99"},
                "invocation": {
                    "configSource": {
                        "entryPoint": "docker/service.Dockerfile",
                    }
                },
                "materials": [{"uri": "pkg:docker/python"}],
            }
        ),
        encoding="utf-8",
    )
    receipt = create_image_security_receipt(
        commit_sha=commit_sha,
        image_reference=image_ref,
        workflow_ref=WORKFLOW_REF,
        run_id="99",
        sbom=sbom,
        provenance=provenance,
        decision="APPROVE",
    )
    if decision != "APPROVE":
        receipt["decision"] = decision
    receipt_path = tmp_path / "receipt.json"
    receipt_path.write_text(json.dumps(receipt), encoding="utf-8")
    return receipt_path, sbom, provenance


def test_update_overlay_digests_updates_all_three_overlays_and_preserves_comments(
    tmp_path: Path,
) -> None:
    _, overlays_root = _copy_overlays(tmp_path)

    result = promoter.update_overlay_digests(overlays_root, digest=NEW_DIGEST, write=True)

    assert len(result.changed_files) == 3
    assert result.unchanged_files == ()
    assert result.previous_digests == {
        "dev": OLD_DIGEST,
        "staging": OLD_DIGEST,
        "production": OLD_DIGEST,
    }
    for env in ("dev", "staging", "production"):
        content = (overlays_root / env / "kustomization.yaml").read_text(encoding="utf-8")
        loaded = yaml.safe_load(content)
        assert loaded["images"][0]["digest"] == NEW_DIGEST
    assert "# dev comment" in (overlays_root / "dev" / "kustomization.yaml").read_text(
        encoding="utf-8"
    )

    second = promoter.update_overlay_digests(overlays_root, digest=NEW_DIGEST, write=True)
    assert second.changed_files == ()
    assert len(second.unchanged_files) == 3


def test_verify_receipt_evidence_accepts_valid_and_rejects_tampering(tmp_path: Path) -> None:
    image_ref = f"{promoter.DEFAULT_IMAGE_NAME}@{NEW_DIGEST}"
    receipt_path, sbom, provenance = _write_verified_evidence(tmp_path, image_ref=image_ref)

    promoter.verify_receipt_evidence(
        receipt_path=receipt_path,
        sbom_path=sbom,
        provenance_path=provenance,
        commit_sha=COMMIT_SHA,
        image_ref=image_ref,
        workflow_ref=WORKFLOW_REF,
    )

    sbom.write_text('{"bomFormat": "CycloneDX", "tampered": true}', encoding="utf-8")
    with pytest.raises(promoter.ImagePromotionError, match="Digest mismatch"):
        promoter.verify_receipt_evidence(
            receipt_path=receipt_path,
            sbom_path=sbom,
            provenance_path=provenance,
            commit_sha=COMMIT_SHA,
            image_ref=image_ref,
            workflow_ref=WORKFLOW_REF,
        )


def test_reconcile_digest_promotion_lifecycle_single_pr_idempotent_and_closed_safe(
    tmp_path: Path,
) -> None:
    repo_root, overlays_root = _copy_overlays(tmp_path)
    state: dict[str, Any] = {"pulls": [], "next_number": 101, "requests": []}
    pushes: list[dict[str, Any]] = []

    def fake_push(**kwargs: Any) -> None:
        pushes.append(kwargs)

    with _client(state) as client:
        # 1. First publication creates exactly one PR without auto-merge or auto-sync.
        first = promoter.reconcile_digest_promotion(
            repo_root=repo_root,
            overlays_root=overlays_root,
            image_name=promoter.DEFAULT_IMAGE_NAME,
            image_ref=f"{promoter.DEFAULT_IMAGE_NAME}@{NEW_DIGEST}",
            digest=NEW_DIGEST,
            commit_sha=COMMIT_SHA,
            workflow_ref=WORKFLOW_REF,
            workflow_run_url="https://github.com/jesser0103/AI-DevSecOps/actions/runs/99",
            github_client=client,
            validate_manifests=False,
            dispatch_ci_workflow="ci.yml",
            push_fn=fake_push,
        )
        assert first.action == "created"
        assert first.pr_number == 101
        assert first.auto_merge is False
        assert first.production_auto_sync is False
        assert len(first.changed_files) == 3
        assert len(pushes) == 1
        assert state["dispatches"] == ["chore/promote-image-digest"]

        # Reset working overlays back to main's OLD_DIGEST before simulating rerun on main.
        promoter.update_overlay_digests(overlays_root, digest=OLD_DIGEST, write=True)

        # 2. Rerunning for the same digest while PR #101 is open is an idempotent no-op.
        rerun_open = promoter.reconcile_digest_promotion(
            repo_root=repo_root,
            overlays_root=overlays_root,
            image_name=promoter.DEFAULT_IMAGE_NAME,
            image_ref=f"{promoter.DEFAULT_IMAGE_NAME}@{NEW_DIGEST}",
            digest=NEW_DIGEST,
            commit_sha=COMMIT_SHA,
            workflow_ref=WORKFLOW_REF,
            workflow_run_url="https://github.com/jesser0103/AI-DevSecOps/actions/runs/100",
            github_client=client,
            validate_manifests=False,
            dispatch_ci_workflow="ci.yml",
            push_fn=fake_push,
        )
        assert rerun_open.action == "unchanged"
        assert rerun_open.pr_number == 101
        assert len(pushes) == 1
        assert len(state["pulls"]) == 1
        assert len(state["dispatches"]) == 1

        # 3. Publishing a newer digest updates PR #101 in place instead of creating PR #102.
        updated = promoter.reconcile_digest_promotion(
            repo_root=repo_root,
            overlays_root=overlays_root,
            image_name=promoter.DEFAULT_IMAGE_NAME,
            image_ref=f"{promoter.DEFAULT_IMAGE_NAME}@{NEXT_DIGEST}",
            digest=NEXT_DIGEST,
            commit_sha="b" * 40,
            workflow_ref=WORKFLOW_REF,
            workflow_run_url="https://github.com/jesser0103/AI-DevSecOps/actions/runs/101",
            github_client=client,
            validate_manifests=False,
            dispatch_ci_workflow="ci.yml",
            push_fn=fake_push,
        )
        assert updated.action == "updated"
        assert updated.pr_number == 101
        assert len(state["pulls"]) == 1
        assert len(pushes) == 2
        assert len(state["dispatches"]) == 2
        assert promoter.extract_digest_marker(state["pulls"][0]["body"]) == NEXT_DIGEST
        assert "manual" in state["pulls"][0]["body"].lower()

        # 4. Closing the PR suppresses reopening or duplicating on reruns for the same digest.
        state["pulls"][0]["state"] = "closed"
        promoter.update_overlay_digests(overlays_root, digest=OLD_DIGEST, write=True)

        after_close = promoter.reconcile_digest_promotion(
            repo_root=repo_root,
            overlays_root=overlays_root,
            image_name=promoter.DEFAULT_IMAGE_NAME,
            image_ref=f"{promoter.DEFAULT_IMAGE_NAME}@{NEXT_DIGEST}",
            digest=NEXT_DIGEST,
            commit_sha="b" * 40,
            workflow_ref=WORKFLOW_REF,
            workflow_run_url="https://github.com/jesser0103/AI-DevSecOps/actions/runs/102",
            github_client=client,
            validate_manifests=False,
            dispatch_ci_workflow="ci.yml",
            push_fn=fake_push,
        )
        assert after_close.action == "skipped-closed"
        assert after_close.pr_number == 101
        assert len(state["pulls"]) == 1
        assert len(pushes) == 2
        assert len(state["dispatches"]) == 2

        # 5. Once a brand-new digest is published, a new PR is opened cleanly.
        fourth_digest = "sha256:" + ("4" * 64)
        after_new_digest = promoter.reconcile_digest_promotion(
            repo_root=repo_root,
            overlays_root=overlays_root,
            image_name=promoter.DEFAULT_IMAGE_NAME,
            image_ref=f"{promoter.DEFAULT_IMAGE_NAME}@{fourth_digest}",
            digest=fourth_digest,
            commit_sha="c" * 40,
            workflow_ref=WORKFLOW_REF,
            workflow_run_url="https://github.com/jesser0103/AI-DevSecOps/actions/runs/103",
            github_client=client,
            validate_manifests=False,
            dispatch_ci_workflow="ci.yml",
            push_fn=fake_push,
        )
        assert after_new_digest.action == "created"
        assert after_new_digest.pr_number == 102
        assert len(state["pulls"]) == 2
        assert len(state["dispatches"]) == 3
        assert all("/merge" not in request[1] for request in state["requests"])
        assert all(request[0] != "PUT" for request in state["requests"])


def test_real_git_commit_and_push_creates_single_overlay_commit(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    work_repo = tmp_path / "work"
    subprocess.run(
        ["git", "init", "-b", "main", str(work_repo)],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "config", "user.name", "ci-bot"], cwd=work_repo, check=True, capture_output=True
    )
    subprocess.run(
        ["git", "config", "user.email", "ci-bot@example.com"],
        cwd=work_repo,
        check=True,
        capture_output=True,
    )

    overlays_root = work_repo / "deploy" / "kubernetes" / "overlays"
    for env in ("dev", "staging", "production"):
        env_dir = overlays_root / env
        env_dir.mkdir(parents=True, exist_ok=True)
        (env_dir / "kustomization.yaml").write_text(
            f"apiVersion: kustomize.config.k8s.io/v1beta1\n"
            f"kind: Kustomization\n"
            f"images:\n"
            f"  - name: {promoter.DEFAULT_IMAGE_NAME}\n"
            f"    newName: {promoter.DEFAULT_IMAGE_NAME}\n"
            f"    digest: {OLD_DIGEST}\n",
            encoding="utf-8",
        )
    subprocess.run(["git", "add", "."], cwd=work_repo, check=True, capture_output=True)
    subprocess.run(
        ["git", "commit", "-m", "initial overlays"], cwd=work_repo, check=True, capture_output=True
    )

    pushed_calls: list[tuple[Path, tuple[str, ...]]] = []
    real_run_git = promoter._run_git

    def run_git_capturing_push(repo_root: Path, *args: str) -> str:
        if args and args[0] == "push":
            pushed_calls.append((repo_root, args))
            return ""
        return real_run_git(repo_root, *args)

    monkeypatch.setattr(promoter, "_run_git", run_git_capturing_push)

    state: dict[str, Any] = {"pulls": [], "next_number": 55, "requests": []}
    with _client(state) as client:
        outcome = promoter.reconcile_digest_promotion(
            repo_root=work_repo,
            overlays_root=overlays_root,
            image_name=promoter.DEFAULT_IMAGE_NAME,
            image_ref=f"{promoter.DEFAULT_IMAGE_NAME}@{NEW_DIGEST}",
            digest=NEW_DIGEST,
            commit_sha=COMMIT_SHA,
            workflow_ref=WORKFLOW_REF,
            workflow_run_url=None,
            github_client=client,
            validate_manifests=False,
        )

    assert outcome.action == "created"
    assert outcome.pr_number == 55
    assert pushed_calls == [
        (work_repo, ("push", "--force", "origin", "HEAD:refs/heads/chore/promote-image-digest"))
    ]
    changed = subprocess.check_output(
        ["git", "diff", "--name-only", "main..chore/promote-image-digest"],
        cwd=work_repo,
        text=True,
    ).splitlines()
    assert sorted(changed) == [
        "deploy/kubernetes/overlays/dev/kustomization.yaml",
        "deploy/kubernetes/overlays/production/kustomization.yaml",
        "deploy/kubernetes/overlays/staging/kustomization.yaml",
    ]
    commit_count = subprocess.check_output(
        ["git", "rev-list", "--count", "main..chore/promote-image-digest"],
        cwd=work_repo,
        text=True,
    ).strip()
    assert commit_count == "1"


def test_cli_dry_run_validates_overlays_and_rejects_bad_inputs(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    repo_root, overlays_root = _copy_overlays(tmp_path)
    image_ref = f"{promoter.DEFAULT_IMAGE_NAME}@{NEW_DIGEST}"
    receipt_path, sbom, provenance = _write_verified_evidence(tmp_path, image_ref=image_ref)
    original_overlays = {
        env: (overlays_root / env / "kustomization.yaml").read_text(encoding="utf-8")
        for env in ("dev", "staging", "production")
    }

    exit_code = promoter.main(
        [
            "--image-ref",
            image_ref,
            "--commit-sha",
            COMMIT_SHA,
            "--repo-root",
            str(repo_root),
            "--overlays-root",
            str(overlays_root),
            "--receipt",
            str(receipt_path),
            "--sbom",
            str(sbom),
            "--provenance",
            str(provenance),
            "--skip-manifest-validation",
            "--dry-run",
        ]
    )
    assert exit_code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["action"] == "dry-run-updated"
    assert payload["auto_merge"] is False
    assert payload["production_auto_sync"] is False
    assert len(payload["changed_files"]) == 3
    for env, original in original_overlays.items():
        assert (overlays_root / env / "kustomization.yaml").read_text(encoding="utf-8") == original

    bad_exit = promoter.main(
        [
            "--image-ref",
            f"{promoter.DEFAULT_IMAGE_NAME}:main",
            "--commit-sha",
            COMMIT_SHA,
            "--repo-root",
            str(repo_root),
            "--overlays-root",
            str(overlays_root),
            "--dry-run",
        ]
    )
    assert bad_exit == 1

    # Confirm dry-run succeeds cleanly when --overlays-root lives outside --repo-root
    external_overlays = tmp_path / "external_overlays"
    for env in ("dev", "staging", "production"):
        env_dir = external_overlays / env
        env_dir.mkdir(parents=True, exist_ok=True)
        (env_dir / "kustomization.yaml").write_text(
            f"apiVersion: kustomize.config.k8s.io/v1beta1\n"
            f"kind: Kustomization\n"
            f"images:\n"
            f"  - name: {promoter.DEFAULT_IMAGE_NAME}\n"
            f"    newName: {promoter.DEFAULT_IMAGE_NAME}\n"
            f"    digest: {OLD_DIGEST}\n",
            encoding="utf-8",
        )
    external_before = {
        env: (external_overlays / env / "kustomization.yaml").read_text(encoding="utf-8")
        for env in ("dev", "staging", "production")
    }
    ext_exit = promoter.main(
        [
            "--image-ref",
            image_ref,
            "--commit-sha",
            COMMIT_SHA,
            "--repo-root",
            str(repo_root),
            "--overlays-root",
            str(external_overlays),
            "--skip-manifest-validation",
            "--dry-run",
        ]
    )
    assert ext_exit == 0
    ext_payload = json.loads(capsys.readouterr().out)
    assert ext_payload["action"] == "dry-run-updated"
    assert len(ext_payload["changed_files"]) == 3
    for env, original in external_before.items():
        assert (external_overlays / env / "kustomization.yaml").read_text(
            encoding="utf-8"
        ) == original


def test_cli_dry_run_validates_a_disposable_copy_without_mutating_overlays(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    repo_root, overlays_root = _copy_overlays(tmp_path)
    calls: list[tuple[Path, Path, str]] = []

    def fake_validate(repo: Path, overlays: Path, kustomize: str) -> None:
        calls.append((repo, overlays, kustomize))
        assert overlays.resolve() != overlays_root.resolve()
        assert NEW_DIGEST in (overlays / "dev" / "kustomization.yaml").read_text(encoding="utf-8")
        assert OLD_DIGEST in (overlays_root / "dev" / "kustomization.yaml").read_text(
            encoding="utf-8"
        )

    monkeypatch.setattr(promoter, "_run_manifest_validator", fake_validate)
    code = promoter.main(
        [
            "--image-ref",
            f"{promoter.DEFAULT_IMAGE_NAME}@{NEW_DIGEST}",
            "--commit-sha",
            COMMIT_SHA,
            "--repo-root",
            str(repo_root),
            "--overlays-root",
            str(overlays_root),
            "--kustomize",
            "synthetic-kustomize",
            "--dry-run",
        ]
    )
    assert code == 0
    assert len(calls) == 1
    assert calls[0][0] == repo_root
    assert calls[0][2] == "synthetic-kustomize"
    payload = json.loads(capsys.readouterr().out)
    assert payload["action"] == "dry-run-updated"
    assert OLD_DIGEST in (overlays_root / "dev" / "kustomization.yaml").read_text(encoding="utf-8")


def test_commit_and_push_rejects_overlay_paths_outside_repo_root(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo_root = tmp_path / "repo"
    repo_root.mkdir()
    outside = tmp_path / "outside.yaml"
    outside.write_text("images: []\n", encoding="utf-8")
    git_calls: list[str] = []
    monkeypatch.setattr(promoter, "_run_git", lambda *_args: git_calls.append("called") or "")

    with pytest.raises(promoter.ImagePromotionError, match="outside repository root"):
        promoter.commit_and_push_overlay_branch(
            repo_root=repo_root,
            changed_files=[outside],
            branch_name="chore/promote-image-digest",
            digest=NEW_DIGEST,
            commit_sha=COMMIT_SHA,
        )
    assert git_calls == []


def test_missing_manifest_validator_fails_closed(tmp_path: Path) -> None:
    repo_root, overlays_root = _copy_overlays(tmp_path)
    with pytest.raises(promoter.ImagePromotionError, match="Manifest validator not found"):
        promoter._run_manifest_validator(repo_root, overlays_root, "kustomize")


def test_repo_overlays_still_pass_validate_manifests_after_simulated_digest_bump(
    tmp_path: Path,
) -> None:
    from scripts import validate_manifests as validator

    kustomize = shutil.which("kustomize")
    kubectl = shutil.which("kubectl")
    if kustomize is None and kubectl is None:
        pytest.skip("neither kustomize nor kubectl is installed on PATH")

    deploy_copy = tmp_path / "deploy"
    shutil.copytree(REPO / "deploy", deploy_copy)
    overlays_root = deploy_copy / "kubernetes" / "overlays"
    result = promoter.update_overlay_digests(overlays_root, digest=NEW_DIGEST, write=True)
    assert len(result.changed_files) == 3

    if kustomize is not None:
        promoter._run_manifest_validator(REPO, overlays_root, kustomize)
        return

    assert kubectl is not None
    if os.name == "nt":
        wrapper = tmp_path / "kustomize.cmd"
        wrapper.write_text(
            f'@echo off\r\n"{kubectl}" kustomize "%~2"\r\n',
            encoding="ascii",
        )
    else:
        wrapper = tmp_path / "kustomize"
        wrapper.write_text(
            f'#!/bin/sh\nexec "{kubectl}" kustomize "$2"\n',
            encoding="utf-8",
        )
        wrapper.chmod(0o755)

    # Exercise the exact subprocess path used by the promoter, including the
    # pinned validator's overlay, Kyverno, and Argo CD checks.
    promoter._run_manifest_validator(REPO, overlays_root, str(wrapper))

    for env in ("dev", "staging", "production"):
        overlay = overlays_root / env
        rendered = subprocess.check_output(
            [kubectl, "kustomize", str(overlay)],
            text=True,
        )
        docs = validator.load_documents(rendered, str(overlay))
        assert any(
            image == f"{promoter.DEFAULT_IMAGE_NAME}@{NEW_DIGEST}"
            for _, image in validator.all_container_images(docs)
        )


def test_verify_cosign_signatures_invokes_all_four_checks_and_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    image_ref = f"{promoter.DEFAULT_IMAGE_NAME}@{NEW_DIGEST}"
    invoked: list[list[str]] = []

    def fake_run(
        cmd: list[str],
        **_: Any,
    ) -> subprocess.CompletedProcess[str]:
        invoked.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)
    promoter.verify_cosign_signatures(image_ref=image_ref, cosign_bin="cosign")

    assert [cmd[1] for cmd in invoked] == [
        "verify",
        "verify-attestation",
        "verify-attestation",
        "verify-attestation",
    ]
    assert [cmd[3] for cmd in invoked[1:]] == [
        "cyclonedx",
        "slsaprovenance",
        "https://ai-devsecops.dev/attestations/security-receipt/v1",
    ]

    def failing_run(
        cmd: list[str],
        **_: Any,
    ) -> subprocess.CompletedProcess[str]:
        if "slsaprovenance" in cmd:
            return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="no matching attestation")
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", failing_run)
    with pytest.raises(promoter.ImagePromotionError, match="SLSA provenance attestation"):
        promoter.verify_cosign_signatures(image_ref=image_ref, cosign_bin="cosign")


def test_cli_requires_github_token_outside_dry_run(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo_root, overlays_root = _copy_overlays(tmp_path)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)

    code = promoter.main(
        [
            "--image-ref",
            f"{promoter.DEFAULT_IMAGE_NAME}@{NEW_DIGEST}",
            "--commit-sha",
            COMMIT_SHA,
            "--repo-root",
            str(repo_root),
            "--overlays-root",
            str(overlays_root),
            "--skip-manifest-validation",
        ]
    )
    assert code == 1


def test_ci_workflow_defines_post_publish_promote_digest_without_auto_merge() -> None:
    ci_path = REPO / ".github" / "workflows" / "ci.yml"
    workflow = yaml.safe_load(ci_path.read_text(encoding="utf-8"))
    jobs = workflow["jobs"]
    on_section = workflow.get("on", workflow.get(True))
    assert isinstance(on_section, dict)
    assert on_section["push"]["branches"] == ["main"]
    assert on_section["push"]["tags"] == ["v*"]
    assert set(on_section["push"]["paths-ignore"]) == {
        "deploy/kubernetes/overlays/dev/kustomization.yaml",
        "deploy/kubernetes/overlays/staging/kustomization.yaml",
        "deploy/kubernetes/overlays/production/kustomization.yaml",
    }

    publish_outputs = jobs["publish-image"]["outputs"]
    assert "image_ref" in publish_outputs
    assert "image_digest" in publish_outputs

    promote = jobs["promote-digest"]
    assert "workflow_dispatch" in on_section
    assert "if" not in jobs["manifests"]
    assert "refs/heads/main" in jobs["publish-image"]["if"]
    assert promote["needs"] == ["publish-image"]
    assert "refs/heads/main" in promote["if"]
    assert promote["concurrency"] == {
        "group": "promote-image-digest",
        "cancel-in-progress": False,
    }
    assert promote["permissions"] == {
        "actions": "write",
        "contents": "write",
        "pull-requests": "write",
    }
    steps = promote["steps"]
    download_steps = [
        step for step in steps if str(step.get("uses", "")).startswith("actions/download-artifact@")
    ]
    assert len(download_steps) == 1
    assert download_steps[0]["with"]["name"] == "service-image-evidence-${{ github.sha }}"
    assert download_steps[0]["with"]["path"] == "evidence"

    promote_script = "\n".join(str(step.get("run", "")) for step in steps)
    assert "scripts/promote_image_digest.py" in promote_script
    assert "--verify-cosign" in promote_script
    assert "--receipt evidence/service-image-receipt.json" in promote_script
    assert "--sbom evidence/service-image-sbom.cdx.json" in promote_script
    assert "--provenance evidence/service-image-provenance.json" in promote_script
    assert "--dispatch-ci-workflow" in promote_script
    verify_step = next(
        step for step in steps if "scripts/promote_image_digest.py" in str(step.get("run", ""))
    )
    assert "DISPATCH_CI_WORKFLOW" in verify_step["env"]
    assert "auto-merge" not in promote_script.lower()
    assert "argocd" not in promote_script.lower()


def _start_fake_github_server(state: dict[str, Any]) -> tuple[ThreadingHTTPServer, str]:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return

        def _read_json(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length else b"{}"
            parsed = json.loads(raw.decode("utf-8"))
            assert isinstance(parsed, dict)
            return parsed

        def _send(self, status: int, payload: dict[str, Any] | list[Any] | None = None) -> None:
            body = b"" if payload is None else json.dumps(payload).encode("utf-8")
            self.send_response(status)
            if payload is not None:
                self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if body:
                self.wfile.write(body)

        def _record_auth(self) -> None:
            state["auth_ok"] = state.get("auth_ok", True) and (
                self.headers.get("Authorization") == "Bearer synthetic-local-token"
            )

        def do_GET(self) -> None:
            self._record_auth()
            path = urlsplit(self.path).path
            state["requests"].append(("GET", path, None))
            if path == "/repos/jesser0103/AI-DevSecOps/pulls":
                self._send(200, state["pulls"])
                return
            self._send(404, {"message": "Not Found"})

        def do_POST(self) -> None:
            self._record_auth()
            path = urlsplit(self.path).path
            payload = self._read_json()
            state["requests"].append(("POST", path, payload))
            if path == "/repos/jesser0103/AI-DevSecOps/pulls":
                number = state["next_number"]
                state["next_number"] += 1
                created = {
                    "number": number,
                    "state": "open",
                    "title": payload["title"],
                    "body": payload["body"],
                    "html_url": f"https://github.com/jesser0103/AI-DevSecOps/pull/{number}",
                    "head": {"ref": payload["head"]},
                    "base": {"ref": payload["base"]},
                }
                state["pulls"].insert(0, created)
                self._send(201, created)
                return
            if path == "/repos/jesser0103/AI-DevSecOps/actions/workflows/ci.yml/dispatches":
                state["dispatches"].append(payload["ref"])
                self._send(204)
                return
            self._send(404, {"message": "Not Found"})

        def do_PATCH(self) -> None:
            self._record_auth()
            path = urlsplit(self.path).path
            payload = self._read_json()
            state["requests"].append(("PATCH", path, payload))
            prefix = "/repos/jesser0103/AI-DevSecOps/pulls/"
            if path.startswith(prefix):
                number = int(path.removeprefix(prefix))
                for pr in state["pulls"]:
                    if pr["number"] == number:
                        pr["title"] = payload["title"]
                        pr["body"] = payload["body"]
                        self._send(200, pr)
                        return
            self._send(404, {"message": "Not Found"})

        def do_PUT(self) -> None:
            self._record_auth()
            path = urlsplit(self.path).path
            self._read_json()
            state["requests"].append(("PUT", path, None))
            self._send(405, {"message": "Method Not Allowed"})

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"


def _init_git_repo_with_remote(repo_root: Path, tmp_path: Path) -> Path:
    subprocess.run(["git", "init", "-b", "main", str(repo_root)], check=True, capture_output=True)
    subprocess.run(
        ["git", "config", "user.name", "ci-bot"], cwd=repo_root, check=True, capture_output=True
    )
    subprocess.run(
        ["git", "config", "user.email", "ci-bot@example.com"],
        cwd=repo_root,
        check=True,
        capture_output=True,
    )
    subprocess.run(["git", "add", "."], cwd=repo_root, check=True, capture_output=True)
    subprocess.run(
        ["git", "commit", "-m", "initial overlays"], cwd=repo_root, check=True, capture_output=True
    )
    bare = tmp_path / "origin.git"
    subprocess.run(["git", "init", "--bare", str(bare)], check=True, capture_output=True)
    subprocess.run(
        ["git", "remote", "add", "origin", str(bare)],
        cwd=repo_root,
        check=True,
        capture_output=True,
    )
    return bare


def test_cli_end_to_end_simulated_publication_against_local_github_api(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    repo_root, overlays_root = _copy_overlays(tmp_path)
    bare = _init_git_repo_with_remote(repo_root, tmp_path)
    state: dict[str, Any] = {
        "pulls": [],
        "next_number": 201,
        "requests": [],
        "dispatches": [],
        "auth_ok": True,
    }
    server, api_url = _start_fake_github_server(state)
    monkeypatch.setenv("GITHUB_TOKEN", "synthetic-local-token")
    image_ref = f"{promoter.DEFAULT_IMAGE_NAME}@{NEW_DIGEST}"
    common_args = [
        "--commit-sha",
        COMMIT_SHA,
        "--workflow-ref",
        WORKFLOW_REF,
        "--workflow-run-url",
        "https://github.com/jesser0103/AI-DevSecOps/actions/runs/500",
        "--repo-root",
        str(repo_root),
        "--overlays-root",
        str(overlays_root),
        "--repo",
        "jesser0103/AI-DevSecOps",
        "--api-url",
        api_url,
        "--dispatch-ci-workflow",
        "ci.yml",
        "--skip-manifest-validation",
    ]
    try:
        assert promoter.main(["--image-ref", image_ref, "--digest", NEW_DIGEST, *common_args]) == 0
        first_io = capsys.readouterr()
        assert "synthetic-local-token" not in first_io.out + first_io.err
        first_payload = json.loads(first_io.out)
        assert first_payload["action"] == "created"
        assert first_payload["pr_number"] == 201
        assert first_payload["auto_merge"] is False
        assert first_payload["production_auto_sync"] is False
        assert len(first_payload["changed_files"]) == 3
        assert state["auth_ok"] is True
        assert len(state["pulls"]) == 1
        assert state["dispatches"] == ["chore/promote-image-digest"]
        assert promoter.extract_digest_marker(state["pulls"][0]["body"]) == NEW_DIGEST
        bare_log = subprocess.check_output(
            [
                "git",
                "--git-dir",
                str(bare),
                "log",
                "--oneline",
                "refs/heads/chore/promote-image-digest",
            ],
            text=True,
        ).splitlines()
        assert len(bare_log) == 2
        assert "chore(deploy): promote signed image" in bare_log[0]
        changed_in_commit = subprocess.check_output(
            [
                "git",
                "--git-dir",
                str(bare),
                "show",
                "--name-only",
                "--format=",
                "refs/heads/chore/promote-image-digest",
            ],
            text=True,
        ).splitlines()
        assert changed_in_commit == [
            "deploy/kubernetes/overlays/dev/kustomization.yaml",
            "deploy/kubernetes/overlays/production/kustomization.yaml",
            "deploy/kubernetes/overlays/staging/kustomization.yaml",
        ]

        subprocess.run(["git", "checkout", "main"], cwd=repo_root, check=True, capture_output=True)
        state["pulls"][0]["state"] = "closed"
        assert promoter.main(["--image-ref", image_ref, "--digest", NEW_DIGEST, *common_args]) == 0
        closed_payload = json.loads(capsys.readouterr().out)
        assert closed_payload["action"] == "skipped-closed"
        assert closed_payload["pr_number"] == 201
        assert len(state["pulls"]) == 1
        assert len(state["dispatches"]) == 1

        fourth_digest = "sha256:" + ("5" * 64)
        fourth_ref = f"{promoter.DEFAULT_IMAGE_NAME}@{fourth_digest}"
        assert (
            promoter.main(["--image-ref", fourth_ref, "--digest", fourth_digest, *common_args]) == 0
        )
        new_payload = json.loads(capsys.readouterr().out)
        assert new_payload["action"] == "created"
        assert new_payload["pr_number"] == 202
        assert len(state["pulls"]) == 2
        assert len(state["dispatches"]) == 2
        assert all(request[0] != "PUT" for request in state["requests"])
        assert all("/merge" not in request[1] for request in state["requests"])
    finally:
        server.shutdown()
        server.server_close()


def test_dispatch_failure_keeps_pr_retryable_for_create_and_update(
    tmp_path: Path,
) -> None:
    repo_root, overlays_root = _copy_overlays(tmp_path)
    state: dict[str, Any] = {
        "pulls": [],
        "next_number": 301,
        "requests": [],
        "dispatch_failures": 1,
    }
    pushes: list[dict[str, Any]] = []

    def fake_push(**kwargs: Any) -> None:
        pushes.append(kwargs)

    def run(digest: str, *, validate_manifests: bool = False) -> promoter.PromotionOutcome:
        with _client(state) as client:
            return promoter.reconcile_digest_promotion(
                repo_root=repo_root,
                overlays_root=overlays_root,
                image_name=promoter.DEFAULT_IMAGE_NAME,
                image_ref=f"{promoter.DEFAULT_IMAGE_NAME}@{digest}",
                digest=digest,
                commit_sha=COMMIT_SHA,
                workflow_ref=WORKFLOW_REF,
                workflow_run_url=None,
                github_client=client,
                validate_manifests=validate_manifests,
                dispatch_ci_workflow="ci.yml",
                push_fn=fake_push,
            )

    with pytest.raises(promoter.ImagePromotionError, match="HTTP 403"):
        run(NEW_DIGEST)
    assert state["pulls"] == []
    assert "dispatches" not in state
    assert len(pushes) == 1

    # The next workflow run starts from main's unchanged overlays and retries both steps.
    promoter.update_overlay_digests(overlays_root, digest=OLD_DIGEST, write=True)
    created = run(NEW_DIGEST)
    assert created.action == "created"
    assert created.pr_number == 301
    assert len(state["pulls"]) == 1
    assert state["dispatches"] == ["chore/promote-image-digest"]
    assert promoter.extract_digest_marker(state["pulls"][0]["body"]) == NEW_DIGEST
    assert len(pushes) == 2

    # An in-place update must not rewrite the PR body marker until dispatch succeeds.
    state["dispatch_failures"] = 1
    promoter.update_overlay_digests(overlays_root, digest=OLD_DIGEST, write=True)
    with pytest.raises(promoter.ImagePromotionError, match="HTTP 403"):
        run(NEXT_DIGEST)
    assert promoter.extract_digest_marker(state["pulls"][0]["body"]) == NEW_DIGEST
    assert len(state["dispatches"]) == 1

    promoter.update_overlay_digests(overlays_root, digest=OLD_DIGEST, write=True)
    updated = run(NEXT_DIGEST)
    assert updated.action == "updated"
    assert updated.pr_number == 301
    assert promoter.extract_digest_marker(state["pulls"][0]["body"]) == NEXT_DIGEST
    assert len(state["dispatches"]) == 2


def test_dispatch_failure_is_fail_closed_and_rejects_invalid_workflow_id() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if request.method == "GET" and path == "/repos/jesser0103/AI-DevSecOps/pulls":
            return httpx.Response(200, json=[])
        if request.method == "POST" and path == "/repos/jesser0103/AI-DevSecOps/pulls":
            payload = json.loads(request.content.decode("utf-8"))
            return httpx.Response(
                201,
                json={
                    "number": 7,
                    "state": "open",
                    "title": payload["title"],
                    "body": payload["body"],
                    "html_url": "https://github.com/jesser0103/AI-DevSecOps/pull/7",
                },
            )
        if request.method == "POST" and path.endswith("/actions/workflows/ci.yml/dispatches"):
            return httpx.Response(403, json={"message": "Resource not accessible by integration"})
        return httpx.Response(404, json={"message": f"Unhandled {request.method} {path}"})

    with (
        promoter.GitHubPullRequestClient(
            repo_slug="jesser0103/AI-DevSecOps",
            token="synthetic-token",
            transport=httpx.MockTransport(handler),
        ) as client,
        pytest.raises(promoter.ImagePromotionError, match="HTTP 403"),
    ):
        client.dispatch_workflow(workflow_id="ci.yml", ref="chore/promote-image-digest")

    with (
        promoter.GitHubPullRequestClient(
            repo_slug="jesser0103/AI-DevSecOps",
            token="synthetic-token",
            transport=httpx.MockTransport(handler),
        ) as client,
        pytest.raises(promoter.ImagePromotionError, match="Invalid workflow id"),
    ):
        client.dispatch_workflow(workflow_id="../evil", ref="main")


def test_invalid_yaml_digest_update_fails_without_echoing_manifest_content(
    tmp_path: Path,
) -> None:
    repo_root, overlays_root = _copy_overlays(tmp_path)
    broken = overlays_root / "production" / "kustomization.yaml"
    marker = "sensitive-manifest-content-do-not-echo"
    broken.write_text(f"images: [{marker}\n", encoding="utf-8")

    with pytest.raises(promoter.ImagePromotionError) as exc_info:
        promoter.update_overlay_digests(overlays_root, digest=NEW_DIGEST, write=False)

    assert marker not in str(exc_info.value)
    assert repo_root.exists()


def test_script_never_exposes_merge_api_and_builds_manual_review_body() -> None:
    source = (REPO / "scripts" / "promote_image_digest.py").read_text(encoding="utf-8")
    assert "/merge" not in source
    assert "merge_pull" not in source

    body = promoter.build_pr_body(
        image_ref=f"{promoter.DEFAULT_IMAGE_NAME}@{NEW_DIGEST}",
        digest=NEW_DIGEST,
        commit_sha=COMMIT_SHA,
        workflow_ref=WORKFLOW_REF,
        previous_digests={"dev": OLD_DIGEST, "staging": OLD_DIGEST, "production": OLD_DIGEST},
        workflow_run_url="https://github.com/jesser0103/AI-DevSecOps/actions/runs/1",
    )
    assert promoter.extract_digest_marker(body) == NEW_DIGEST
    assert "Auto-merge is disabled" in body
    assert "manual Argo CD syncs" in body
