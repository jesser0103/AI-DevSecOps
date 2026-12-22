#!/usr/bin/env python3
"""Promote a verified signed main image digest across Kubernetes overlays via one PR.

The script is designed for post-publication GitOps promotion:
- Verifies digest format and, when evidence artifacts are supplied, verifies the
  signed image security receipt (`security_py.receipts.image`) and optional Cosign
  signature + SBOM/provenance/security-receipt attestations before modifying manifests.
- Updates `images[].digest` in `deploy/kubernetes/overlays/{dev,staging,production}/kustomization.yaml`
  in a single commit.
- Reconciles at most one open digest-bump PR via the GitHub API:
  - Reruns for an already-open digest PR are idempotent no-ops.
  - A closed PR for the exact same digest is never reopened or duplicated until
    a new digest is published.
  - An open PR for an older digest is updated in place rather than opening a second PR.
- Never enables auto-merge and never triggers Argo CD sync for production.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Self

import httpx
import yaml

_REPO_ROOT = Path(__file__).resolve().parents[1]
_SRC_DIR = _REPO_ROOT / "src"
if str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from security_py.receipts.image import (
    IMAGE_RECEIPT_PREDICATE_TYPE,
    load_and_verify_image_receipt,
)

DEFAULT_IMAGE_NAME = "ghcr.io/jesser0103/ai-devsecops"
DEFAULT_OVERLAYS = ("dev", "staging", "production")
DEFAULT_BRANCH_NAME = "chore/promote-image-digest"
DEFAULT_WORKFLOW_REF = (
    "https://github.com/jesser0103/AI-DevSecOps/.github/workflows/ci.yml@refs/heads/main"
)
DEFAULT_ISSUER = "https://token.actions.githubusercontent.com"

DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{7,64}$")
REPO_SLUG_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
WORKFLOW_ID_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
DIGEST_MARKER_RE = re.compile(r"<!--\s*aida-image-digest:\s*(sha256:[0-9a-f]{64})\s*-->")


class ImagePromotionError(RuntimeError):
    """Raised when digest promotion validation, git operations, or GitHub calls fail."""


@dataclass(frozen=True)
class OverlayUpdateResult:
    """Summary of overlay kustomization digest updates."""

    digest: str
    changed_files: tuple[Path, ...]
    unchanged_files: tuple[Path, ...]
    previous_digests: dict[str, str]


@dataclass(frozen=True)
class PromotionOutcome:
    """Structured outcome emitted by `promote_image_digest`."""

    action: str
    digest: str
    image_ref: str
    commit_sha: str
    branch: str
    pr_number: int | None = None
    pr_url: str | None = None
    changed_files: tuple[str, ...] = ()
    auto_merge: bool = False
    production_auto_sync: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "action": self.action,
            "digest": self.digest,
            "image_ref": self.image_ref,
            "commit_sha": self.commit_sha,
            "branch": self.branch,
            "pr_number": self.pr_number,
            "pr_url": self.pr_url,
            "changed_files": list(self.changed_files),
            "auto_merge": self.auto_merge,
            "production_auto_sync": self.production_auto_sync,
        }


def parse_image_target(
    *,
    image_name: str,
    image_ref: str | None,
    digest: str | None,
) -> tuple[str, str]:
    """Validate and return `(normalized_image_ref, sha256_digest)`."""
    clean_name = image_name.strip()
    if not clean_name or "@" in clean_name:
        raise ImagePromotionError(f"Invalid base image repository name: {image_name!r}")

    extracted_digest = digest.strip() if digest else ""
    if image_ref:
        raw_ref = image_ref.strip()
        if "@" not in raw_ref:
            raise ImagePromotionError(f"--image-ref must be digest-pinned: {image_ref!r}")
        ref_repo, ref_digest = raw_ref.split("@", 1)
        if ref_repo != clean_name:
            raise ImagePromotionError(
                f"Image repository {ref_repo!r} does not match expected {clean_name!r}"
            )
        if extracted_digest and extracted_digest != ref_digest:
            raise ImagePromotionError(
                f"--digest {extracted_digest!r} contradicts --image-ref digest {ref_digest!r}"
            )
        extracted_digest = ref_digest

    if not DIGEST_RE.match(extracted_digest):
        raise ImagePromotionError(
            f"Digest must match sha256:<64 lowercase hex>, got {extracted_digest!r}"
        )
    return f"{clean_name}@{extracted_digest}", extracted_digest


def validate_commit_sha(commit_sha: str) -> str:
    clean = commit_sha.strip()
    if not COMMIT_SHA_RE.match(clean):
        raise ImagePromotionError(f"Commit SHA must be lowercase hex, got {commit_sha!r}")
    return clean


def digest_marker(digest: str) -> str:
    return f"<!-- aida-image-digest: {digest} -->"


def extract_digest_marker(body: str | None) -> str | None:
    if not isinstance(body, str):
        return None
    match = DIGEST_MARKER_RE.search(body)
    return match.group(1) if match else None


def verify_cosign_signatures(
    *,
    image_ref: str,
    workflow_ref: str = DEFAULT_WORKFLOW_REF,
    issuer: str = DEFAULT_ISSUER,
    cosign_bin: str = "cosign",
) -> None:
    """Verify Cosign signature, CycloneDX SBOM, SLSA provenance, and security receipt."""
    commands: list[tuple[str, list[str]]] = [
        (
            "image signature",
            [
                cosign_bin,
                "verify",
                "--certificate-identity",
                workflow_ref,
                "--certificate-oidc-issuer",
                issuer,
                image_ref,
            ],
        ),
        (
            "CycloneDX SBOM attestation",
            [
                cosign_bin,
                "verify-attestation",
                "--type",
                "cyclonedx",
                "--certificate-identity",
                workflow_ref,
                "--certificate-oidc-issuer",
                issuer,
                image_ref,
            ],
        ),
        (
            "SLSA provenance attestation",
            [
                cosign_bin,
                "verify-attestation",
                "--type",
                "slsaprovenance",
                "--certificate-identity",
                workflow_ref,
                "--certificate-oidc-issuer",
                issuer,
                image_ref,
            ],
        ),
        (
            "image security receipt attestation",
            [
                cosign_bin,
                "verify-attestation",
                "--type",
                IMAGE_RECEIPT_PREDICATE_TYPE,
                "--certificate-identity",
                workflow_ref,
                "--certificate-oidc-issuer",
                issuer,
                image_ref,
            ],
        ),
    ]
    for label, cmd in commands:
        try:
            proc = subprocess.run(cmd, check=False, capture_output=True, text=True)
        except OSError as exc:
            raise ImagePromotionError(f"Failed to invoke {cosign_bin} for {label}: {exc}") from exc
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout or "cosign exited non-zero").strip()
            raise ImagePromotionError(f"Cosign verification failed for {label}: {detail[:300]}")


def verify_receipt_evidence(
    *,
    receipt_path: Path,
    sbom_path: Path | None,
    provenance_path: Path | None,
    commit_sha: str,
    image_ref: str,
    workflow_ref: str,
) -> None:
    """Verify the signed image security receipt artifact before bumping manifests."""
    result = load_and_verify_image_receipt(
        receipt_path,
        sbom=sbom_path,
        provenance=provenance_path,
        expected_commit_sha=commit_sha,
        expected_image_reference=image_ref,
        expected_workflow_ref=workflow_ref,
    )
    if not result.valid or result.decision != "APPROVE":
        reason = "; ".join(result.errors) or f"unexpected decision {result.decision!r}"
        raise ImagePromotionError(f"Image security receipt verification failed: {reason}")


def _rewrite_kustomization_digest(
    text: str,
    *,
    image_name: str,
    new_digest: str,
    file_label: Path,
) -> tuple[str, str]:
    try:
        parsed = yaml.safe_load(text)
    except yaml.YAMLError:
        raise ImagePromotionError(f"{file_label}: invalid YAML in kustomization") from None
    if not isinstance(parsed, Mapping):
        raise ImagePromotionError(f"{file_label}: kustomization must be a YAML mapping")

    images = parsed.get("images")
    if not isinstance(images, list):
        raise ImagePromotionError(f"{file_label}: missing 'images' list")

    matching = [
        entry for entry in images if isinstance(entry, Mapping) and entry.get("name") == image_name
    ]
    if len(matching) != 1:
        raise ImagePromotionError(
            f"{file_label}: expected exactly one images entry for {image_name!r}, "
            f"found {len(matching)}"
        )
    old_digest = matching[0].get("digest")
    if not isinstance(old_digest, str) or not DIGEST_RE.match(old_digest):
        raise ImagePromotionError(
            f"{file_label}: existing digest for {image_name!r} is missing or invalid: {old_digest!r}"
        )

    if old_digest == new_digest:
        return text, old_digest

    line_ending = "\r\n" if "\r\n" in text else "\n"
    trailing_newline = text.endswith("\n")
    lines = text.splitlines()

    replaced = False
    in_images = False
    images_indent = 0
    in_target_entry = False

    for index, line in enumerate(lines):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        indent = len(line) - len(line.lstrip(" "))
        if stripped == "images:":
            in_images = True
            images_indent = indent
            in_target_entry = False
            continue

        if in_images:
            if indent <= images_indent and not stripped.startswith("-"):
                in_images = False
                in_target_entry = False
                continue

            if stripped.startswith("-"):
                item_content = stripped[1:].strip()
                in_target_entry = item_content == f"name: {image_name}"
                continue

            if in_target_entry:
                digest_match = re.match(
                    r"^(\s*digest:\s*)(sha256:[0-9a-f]{64})(\s*(?:#.*)?)$", line
                )
                if digest_match:
                    lines[index] = f"{digest_match.group(1)}{new_digest}{digest_match.group(3)}"
                    replaced = True
                    break

    if not replaced:
        raise ImagePromotionError(
            f"{file_label}: could not locate digest line for images[].name == {image_name!r}"
        )

    updated = line_ending.join(lines) + (line_ending if trailing_newline else "")
    try:
        reloaded = yaml.safe_load(updated)
    except yaml.YAMLError:
        raise ImagePromotionError(
            f"{file_label}: updated kustomization is not valid YAML"
        ) from None
    if not isinstance(reloaded, Mapping):
        raise ImagePromotionError(f"{file_label}: updated kustomization failed YAML verification")

    reloaded_images = reloaded.get("images")
    if not isinstance(reloaded_images, list):
        raise ImagePromotionError(f"{file_label}: updated kustomization lost 'images' section")
    reloaded_match = [
        entry
        for entry in reloaded_images
        if isinstance(entry, Mapping) and entry.get("name") == image_name
    ]
    if len(reloaded_match) != 1 or reloaded_match[0].get("digest") != new_digest:
        raise ImagePromotionError(f"{file_label}: digest replacement verification failed")

    return updated, old_digest


def update_overlay_digests(
    overlays_root: Path,
    *,
    image_name: str = DEFAULT_IMAGE_NAME,
    digest: str,
    overlays: Sequence[str] = DEFAULT_OVERLAYS,
    write: bool = True,
) -> OverlayUpdateResult:
    """Update `images[].digest` across the configured deployment overlays."""
    if not DIGEST_RE.match(digest):
        raise ImagePromotionError(f"Invalid digest: {digest!r}")

    changed: list[Path] = []
    unchanged: list[Path] = []
    previous_digests: dict[str, str] = {}
    pending_writes: list[tuple[Path, str]] = []

    for env in overlays:
        path = overlays_root / env / "kustomization.yaml"
        if not path.is_file():
            raise ImagePromotionError(f"Overlay kustomization file does not exist: '{path}'")
        try:
            original = path.read_text(encoding="utf-8")
        except (OSError, UnicodeError) as exc:
            raise ImagePromotionError(
                f"Cannot read overlay kustomization '{path}': {type(exc).__name__}"
            ) from None
        updated, old_digest = _rewrite_kustomization_digest(
            original,
            image_name=image_name,
            new_digest=digest,
            file_label=path,
        )
        previous_digests[env] = old_digest
        if updated != original:
            changed.append(path)
            pending_writes.append((path, updated))
        else:
            unchanged.append(path)

    if write:
        for path, content in pending_writes:
            try:
                path.write_text(content, encoding="utf-8")
            except OSError as exc:
                raise ImagePromotionError(
                    f"Cannot write overlay kustomization '{path}': {type(exc).__name__}"
                ) from None

    return OverlayUpdateResult(
        digest=digest,
        changed_files=tuple(changed),
        unchanged_files=tuple(unchanged),
        previous_digests=previous_digests,
    )


def build_pr_title(digest: str) -> str:
    return f"chore(deploy): promote signed main image digest {digest[:19]}"


def build_pr_body(
    *,
    image_ref: str,
    digest: str,
    commit_sha: str,
    workflow_ref: str,
    previous_digests: Mapping[str, str],
    workflow_run_url: str | None = None,
) -> str:
    prev_lines = "\n".join(
        f"- `{env}`: `{old}` -> `{digest}`" for env, old in sorted(previous_digests.items())
    )
    run_line = f"- Source publish run: {workflow_run_url}\n" if workflow_run_url else ""
    return (
        f"{digest_marker(digest)}\n"
        f"## Promote Verified Signed Image Digest\n\n"
        f"- Image reference: `{image_ref}`\n"
        f"- Source commit: `{commit_sha}`\n"
        f"- Verified signer identity: `{workflow_ref}`\n"
        f"{run_line}\n"
        f"### Updated Overlays\n\n"
        f"{prev_lines}\n\n"
        f"### Promotion Controls\n\n"
        f"- Auto-merge is disabled; a reviewer must inspect CI (`manifests`, Kyverno, and overlay checks).\n"
        f"- `aida-production` and `aida-policies-enforce` remain manual Argo CD syncs; "
        f"run `python scripts/check_production_readiness.py` and review PolicyReports before production sync.\n"
    )


class GitHubPullRequestClient:
    """Thin GitHub REST client for listing, creating, and updating digest promotion PRs."""

    def __init__(
        self,
        *,
        repo_slug: str,
        token: str,
        api_base: str = "https://api.github.com",
        transport: httpx.BaseTransport | None = None,
        timeout: float = 20.0,
    ) -> None:
        if not REPO_SLUG_RE.match(repo_slug):
            raise ImagePromotionError(f"Invalid repository slug: {repo_slug!r}")
        if not token.strip():
            raise ImagePromotionError("GitHub token is required for PR reconciliation")
        self.owner, self.repo = repo_slug.split("/", 1)
        self.repo_slug = repo_slug
        self._client = httpx.Client(
            base_url=api_base.rstrip("/"),
            headers={
                "Authorization": f"Bearer {token.strip()}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "aida-digest-promoter",
            },
            timeout=timeout,
            transport=transport,
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _request_json(self, method: str, path: str, **kwargs: Any) -> Any:
        response = self._client.request(method, path, **kwargs)
        if response.status_code >= 400:
            raise ImagePromotionError(
                f"GitHub API {method} {path} returned HTTP {response.status_code}: "
                f"{response.text[:300]}"
            )
        try:
            return response.json()
        except ValueError:
            raise ImagePromotionError(
                f"GitHub API {method} {path} returned a non-JSON response"
            ) from None

    def list_branch_pulls(
        self,
        *,
        head_branch: str,
        base_branch: str,
        max_pages: int = 10,
    ) -> list[dict[str, Any]]:
        """List open and closed pull requests for `head_branch` targeting `base_branch`."""
        pulls: list[dict[str, Any]] = []
        for page in range(1, max_pages + 1):
            batch = self._request_json(
                "GET",
                f"/repos/{self.owner}/{self.repo}/pulls",
                params={
                    "state": "all",
                    "head": f"{self.owner}:{head_branch}",
                    "base": base_branch,
                    "sort": "updated",
                    "direction": "desc",
                    "per_page": 100,
                    "page": page,
                },
            )
            if not isinstance(batch, list):
                raise ImagePromotionError("Unexpected non-list response from GitHub pulls API")
            pulls.extend(item for item in batch if isinstance(item, dict))
            if len(batch) < 100:
                break
        return pulls

    def create_pull(
        self,
        *,
        title: str,
        body: str,
        head_branch: str,
        base_branch: str,
    ) -> dict[str, Any]:
        payload = {
            "title": title,
            "body": body,
            "head": head_branch,
            "base": base_branch,
            "maintainer_can_modify": True,
            "draft": False,
        }
        created = self._request_json(
            "POST",
            f"/repos/{self.owner}/{self.repo}/pulls",
            json=payload,
        )
        if not isinstance(created, dict):
            raise ImagePromotionError("Unexpected non-dict response creating GitHub pull request")
        return created

    def update_pull(
        self,
        number: int,
        *,
        title: str,
        body: str,
    ) -> dict[str, Any]:
        updated = self._request_json(
            "PATCH",
            f"/repos/{self.owner}/{self.repo}/pulls/{number}",
            json={"title": title, "body": body},
        )
        if not isinstance(updated, dict):
            raise ImagePromotionError("Unexpected non-dict response updating GitHub pull request")
        return updated

    def dispatch_workflow(self, *, workflow_id: str, ref: str) -> None:
        """Trigger `workflow_dispatch` on a branch so CI checks run on bot PRs."""
        if not WORKFLOW_ID_RE.match(workflow_id):
            raise ImagePromotionError(f"Invalid workflow id: {workflow_id!r}")
        branch = ref.removeprefix("refs/heads/").strip()
        if not branch or branch.startswith("refs/"):
            raise ImagePromotionError(f"Invalid dispatch branch ref: {ref!r}")
        self._request_no_content(
            "POST",
            f"/repos/{self.owner}/{self.repo}/actions/workflows/{workflow_id}/dispatches",
            json={"ref": branch},
        )

    def _request_no_content(self, method: str, path: str, **kwargs: Any) -> None:
        response = self._client.request(method, path, **kwargs)
        if not 200 <= response.status_code < 300:
            raise ImagePromotionError(
                f"GitHub API {method} {path} returned HTTP {response.status_code}: "
                f"{response.text[:300]}"
            )


def _run_git(repo_root: Path, *args: str) -> str:
    try:
        proc = subprocess.run(
            ["git", *args],
            cwd=repo_root,
            check=False,
            capture_output=True,
            text=True,
        )
    except OSError as exc:
        raise ImagePromotionError(f"git {' '.join(args)} failed: {type(exc).__name__}") from None
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or f"git {' '.join(args)} failed").strip()
        raise ImagePromotionError(f"git {' '.join(args)} failed: {detail[:300]}")
    return proc.stdout.strip()


def _display_path(path: Path, repo_root: Path) -> str:
    resolved_path = path.resolve()
    resolved_root = repo_root.resolve()
    try:
        return resolved_path.relative_to(resolved_root).as_posix()
    except ValueError:
        return resolved_path.as_posix()


def commit_and_push_overlay_branch(
    *,
    repo_root: Path,
    changed_files: Sequence[Path],
    branch_name: str,
    digest: str,
    commit_sha: str,
    remote: str = "origin",
    push: bool = True,
) -> None:
    """Commit overlay changes on an isolated branch and push to `remote`."""
    if not changed_files:
        raise ImagePromotionError("No changed overlay files to commit")

    relative_files: list[str] = []
    for path in changed_files:
        try:
            relative_files.append(path.resolve().relative_to(repo_root.resolve()).as_posix())
        except ValueError:
            raise ImagePromotionError(
                f"Changed overlay is outside repository root: '{path}'"
            ) from None
    _run_git(repo_root, "checkout", "-B", branch_name)
    _run_git(repo_root, "add", "--", *relative_files)
    _run_git(
        repo_root,
        "commit",
        "-m",
        f"chore(deploy): promote signed image {digest[:19]}",
        "-m",
        f"Source commit: {commit_sha}\nImage digest: {digest}",
    )
    if push:
        _run_git(repo_root, "push", "--force", remote, f"HEAD:refs/heads/{branch_name}")


def _run_manifest_validator(repo_root: Path, overlays_root: Path, kustomize_bin: str) -> None:
    validator_script = repo_root / "scripts" / "validate_manifests.py"
    if not validator_script.is_file():
        raise ImagePromotionError(f"Manifest validator not found: '{validator_script}'")
    kubernetes_root = overlays_root.parent
    deploy_root = kubernetes_root.parent
    try:
        proc = subprocess.run(
            [
                sys.executable,
                str(validator_script),
                "--kustomize",
                kustomize_bin,
                "--kubernetes-root",
                str(kubernetes_root),
                "--kyverno-root",
                str(deploy_root / "kyverno"),
                "--argocd-root",
                str(deploy_root / "argocd"),
            ],
            cwd=repo_root,
            check=False,
            capture_output=True,
            text=True,
        )
    except OSError as exc:
        raise ImagePromotionError(
            f"Failed to invoke manifest validator: {type(exc).__name__}"
        ) from None
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "validate_manifests failed").strip()
        raise ImagePromotionError(f"Manifest validation failed after digest update: {detail[:400]}")


def _validate_preview_manifests(
    *,
    repo_root: Path,
    overlays_root: Path,
    image_name: str,
    digest: str,
    kustomize_bin: str,
) -> None:
    """Validate updated overlays in a temporary copy without touching the source tree."""
    deploy_root = overlays_root.parent.parent
    temp_root: Path | None = None
    try:
        temp_root = Path(tempfile.mkdtemp(prefix="aida-promote-preview-"))
        temp_deploy = temp_root / "deploy"
        shutil.copytree(overlays_root.parent, temp_deploy / "kubernetes")
        for component in ("kyverno", "argocd"):
            source = deploy_root / component
            if source.is_dir():
                shutil.copytree(source, temp_deploy / component)
        temp_overlays_root = temp_deploy / "kubernetes" / "overlays"
        update_overlay_digests(
            temp_overlays_root,
            image_name=image_name,
            digest=digest,
            write=True,
        )
        _run_manifest_validator(repo_root, temp_overlays_root, kustomize_bin)
    except OSError as exc:
        raise ImagePromotionError(
            f"Unable to prepare temporary overlay preview for validation: {type(exc).__name__}"
        ) from None
    finally:
        if temp_root is not None:
            shutil.rmtree(temp_root, ignore_errors=True)


def reconcile_digest_promotion(
    *,
    repo_root: Path,
    overlays_root: Path,
    image_name: str,
    image_ref: str,
    digest: str,
    commit_sha: str,
    workflow_ref: str,
    workflow_run_url: str | None,
    github_client: GitHubPullRequestClient,
    head_branch: str = DEFAULT_BRANCH_NAME,
    base_branch: str = "main",
    remote: str = "origin",
    validate_manifests: bool = True,
    kustomize_bin: str = "kustomize",
    dispatch_ci_workflow: str | None = None,
    push_fn: Any = None,
) -> PromotionOutcome:
    """Update overlays and reconcile the single idempotent digest-bump PR."""
    preview = update_overlay_digests(
        overlays_root,
        image_name=image_name,
        digest=digest,
        write=False,
    )
    if not preview.changed_files:
        return PromotionOutcome(
            action="already-current",
            digest=digest,
            image_ref=image_ref,
            commit_sha=commit_sha,
            branch=head_branch,
        )

    pulls = github_client.list_branch_pulls(
        head_branch=head_branch,
        base_branch=base_branch,
    )
    open_pr = next((pr for pr in pulls if pr.get("state") == "open"), None)

    if open_pr is not None and extract_digest_marker(open_pr.get("body")) == digest:
        return PromotionOutcome(
            action="unchanged",
            digest=digest,
            image_ref=image_ref,
            commit_sha=commit_sha,
            branch=head_branch,
            pr_number=open_pr.get("number"),
            pr_url=open_pr.get("html_url"),
        )

    closed_same_digest = next(
        (
            pr
            for pr in pulls
            if pr.get("state") == "closed" and extract_digest_marker(pr.get("body")) == digest
        ),
        None,
    )
    if closed_same_digest is not None:
        return PromotionOutcome(
            action="skipped-closed",
            digest=digest,
            image_ref=image_ref,
            commit_sha=commit_sha,
            branch=head_branch,
            pr_number=closed_same_digest.get("number"),
            pr_url=closed_same_digest.get("html_url"),
        )

    applied = update_overlay_digests(
        overlays_root,
        image_name=image_name,
        digest=digest,
        write=True,
    )
    if validate_manifests:
        _run_manifest_validator(repo_root, overlays_root, kustomize_bin)

    changed_rel = tuple(_display_path(path, repo_root) for path in applied.changed_files)
    title = build_pr_title(digest)
    body = build_pr_body(
        image_ref=image_ref,
        digest=digest,
        commit_sha=commit_sha,
        workflow_ref=workflow_ref,
        previous_digests=applied.previous_digests,
        workflow_run_url=workflow_run_url,
    )

    if push_fn is not None:
        push_fn(
            repo_root=repo_root,
            changed_files=applied.changed_files,
            branch_name=head_branch,
            digest=digest,
            commit_sha=commit_sha,
            remote=remote,
        )
    else:
        commit_and_push_overlay_branch(
            repo_root=repo_root,
            changed_files=applied.changed_files,
            branch_name=head_branch,
            digest=digest,
            commit_sha=commit_sha,
            remote=remote,
        )

    workflow_id = dispatch_ci_workflow.strip() if dispatch_ci_workflow else ""
    if open_pr is not None:
        number = int(open_pr["number"])
        if workflow_id:
            github_client.dispatch_workflow(workflow_id=workflow_id, ref=head_branch)
        updated_pr = github_client.update_pull(number, title=title, body=body)
        return PromotionOutcome(
            action="updated",
            digest=digest,
            image_ref=image_ref,
            commit_sha=commit_sha,
            branch=head_branch,
            pr_number=updated_pr.get("number", number),
            pr_url=updated_pr.get("html_url", open_pr.get("html_url")),
            changed_files=changed_rel,
        )

    if workflow_id:
        github_client.dispatch_workflow(workflow_id=workflow_id, ref=head_branch)
    created_pr = github_client.create_pull(
        title=title,
        body=body,
        head_branch=head_branch,
        base_branch=base_branch,
    )
    return PromotionOutcome(
        action="created",
        digest=digest,
        image_ref=image_ref,
        commit_sha=commit_sha,
        branch=head_branch,
        pr_number=created_pr.get("number"),
        pr_url=created_pr.get("html_url"),
        changed_files=changed_rel,
    )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image-name", default=DEFAULT_IMAGE_NAME)
    parser.add_argument("--image-ref", default=None)
    parser.add_argument("--digest", default=None)
    parser.add_argument("--commit-sha", required=True)
    parser.add_argument("--workflow-ref", default=DEFAULT_WORKFLOW_REF)
    parser.add_argument("--workflow-run-url", default=None)
    parser.add_argument("--repo-root", type=Path, default=_REPO_ROOT)
    parser.add_argument("--overlays-root", type=Path, default=None)
    parser.add_argument("--receipt", type=Path, default=None)
    parser.add_argument("--sbom", type=Path, default=None)
    parser.add_argument("--provenance", type=Path, default=None)
    parser.add_argument("--verify-cosign", action="store_true")
    parser.add_argument("--cosign", default="cosign")
    parser.add_argument("--kustomize", default="kustomize")
    parser.add_argument("--skip-manifest-validation", action="store_true")
    parser.add_argument(
        "--dispatch-ci-workflow",
        default=None,
        help="Workflow file/id to workflow_dispatch on the promotion branch (e.g. ci.yml)",
    )
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", ""))
    parser.add_argument("--base-branch", default="main")
    parser.add_argument("--head-branch", default=DEFAULT_BRANCH_NAME)
    parser.add_argument("--remote", default="origin")
    parser.add_argument(
        "--api-url",
        default=os.environ.get("GITHUB_API_URL", "https://api.github.com"),
        help="GitHub REST API base URL (defaults to GITHUB_API_URL or api.github.com)",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        image_ref, digest = parse_image_target(
            image_name=args.image_name,
            image_ref=args.image_ref,
            digest=args.digest,
        )
        commit_sha = validate_commit_sha(args.commit_sha)
        repo_root = args.repo_root.resolve()
        overlays_root = (
            args.overlays_root.resolve()
            if args.overlays_root
            else repo_root / "deploy" / "kubernetes" / "overlays"
        )

        if args.verify_cosign:
            verify_cosign_signatures(
                image_ref=image_ref,
                workflow_ref=args.workflow_ref,
                cosign_bin=args.cosign,
            )

        if args.receipt is not None:
            verify_receipt_evidence(
                receipt_path=args.receipt,
                sbom_path=args.sbom,
                provenance_path=args.provenance,
                commit_sha=commit_sha,
                image_ref=image_ref,
                workflow_ref=args.workflow_ref,
            )

        if args.dry_run:
            preview = update_overlay_digests(
                overlays_root,
                image_name=args.image_name,
                digest=digest,
                write=False,
            )
            if not args.skip_manifest_validation and preview.changed_files:
                _validate_preview_manifests(
                    repo_root=repo_root,
                    overlays_root=overlays_root,
                    image_name=args.image_name,
                    digest=digest,
                    kustomize_bin=args.kustomize,
                )
            outcome = PromotionOutcome(
                action="dry-run-updated" if preview.changed_files else "already-current",
                digest=digest,
                image_ref=image_ref,
                commit_sha=commit_sha,
                branch=args.head_branch,
                changed_files=tuple(
                    _display_path(path, repo_root) for path in preview.changed_files
                ),
            )
            print(json.dumps(outcome.to_dict(), sort_keys=True))
            return 0

        token = os.environ.get("GITHUB_TOKEN", "").strip()
        if not token:
            raise ImagePromotionError("GITHUB_TOKEN environment variable is required")
        with GitHubPullRequestClient(
            repo_slug=args.repo, token=token, api_base=args.api_url
        ) as client:
            outcome = reconcile_digest_promotion(
                repo_root=repo_root,
                overlays_root=overlays_root,
                image_name=args.image_name,
                image_ref=image_ref,
                digest=digest,
                commit_sha=commit_sha,
                workflow_ref=args.workflow_ref,
                workflow_run_url=args.workflow_run_url,
                github_client=client,
                head_branch=args.head_branch,
                base_branch=args.base_branch,
                remote=args.remote,
                validate_manifests=not args.skip_manifest_validation,
                kustomize_bin=args.kustomize,
                dispatch_ci_workflow=args.dispatch_ci_workflow,
            )
    except ImagePromotionError as exc:
        print(f"image promotion failed: {exc}", file=sys.stderr)
        return 1
    except httpx.HTTPError as exc:
        print(f"image promotion failed: GitHub API request error: {exc}", file=sys.stderr)
        return 1

    print(json.dumps(outcome.to_dict(), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
