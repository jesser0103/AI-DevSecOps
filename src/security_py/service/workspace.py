"""Per-job workspaces: clone a repository or use a registered checkout.

Clones are created below ``WORKSPACE_ROOT/<tenant>/<job>``, checked out at the
exact commit that was queued, and removed after the worker finishes. Source
paths remain supported for local development and CI fixtures, but they are still
confined to ``SCAN_ROOT``.
"""

from __future__ import annotations

import asyncio
import os
import re
import shutil
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .config import ServiceSettings
from .models import Repository

_SCP_LIKE = re.compile(r"^[A-Za-z0-9._-]+@[A-Za-z0-9.-]+:[^\s]+$")
_SHA = re.compile(r"^[0-9a-fA-F]{7,64}$")


class WorkspaceError(RuntimeError):
    """Raised when a repository cannot be prepared for scanning."""


class InvalidCloneUrlError(ValueError):
    """Raised when a clone URL is not allowed by policy."""


def validate_clone_url(
    url: str,
    *,
    allow_local: bool = False,
    allow_insecure: bool = False,
) -> str:
    """Validate and normalize a repository clone URL.

    Credentials embedded in URLs are rejected: use an SSH agent, a credential
    helper, or a deployment token configured outside the repository row.
    """
    value = url.strip()
    if not value:
        raise InvalidCloneUrlError("Clone URL must not be empty")
    if len(value) > 2048:
        raise InvalidCloneUrlError("Clone URL is too long")
    if value.startswith("-") or any(character.isspace() for character in value):
        raise InvalidCloneUrlError("Clone URL contains unsafe characters")

    if _SCP_LIKE.match(value):
        return value

    if allow_local and "://" not in value:
        local_candidate = Path(value)
        if local_candidate.is_absolute():
            return value

    parsed = urlparse(value)
    scheme = parsed.scheme.lower()
    if scheme in {"http", "git"} and not allow_insecure:
        raise InvalidCloneUrlError(
            f"{scheme} clone URLs are disabled; use https, ssh, or enable insecure git"
        )
    if scheme in {"https", "http", "git"}:
        if not parsed.hostname:
            raise InvalidCloneUrlError("Clone URL must include a host")
        if parsed.username is not None or parsed.password is not None:
            raise InvalidCloneUrlError("Clone URL must not embed credentials")
    elif scheme == "ssh":
        if not parsed.hostname:
            raise InvalidCloneUrlError("Clone URL must include a host")
        if parsed.password is not None:
            raise InvalidCloneUrlError("Clone URL must not embed a password")
    elif scheme == "file":
        if not allow_local:
            raise InvalidCloneUrlError("Local file clone URLs are disabled")
        if not parsed.path:
            raise InvalidCloneUrlError("File clone URL must include a path")
    elif not scheme and allow_local:
        candidate = Path(value)
        if not candidate.is_absolute():
            raise InvalidCloneUrlError("Local clone paths must be absolute")
    else:
        raise InvalidCloneUrlError(f"Unsupported clone URL scheme: {scheme or 'none'}")

    if parsed.query or parsed.fragment:
        raise InvalidCloneUrlError("Clone URL must not include a query or fragment")
    return value


@dataclass
class PreparedWorkspace:
    """A checkout ready for scanning and an optional directory to remove."""

    root: Path
    temporary_root: Path | None = None

    async def aclose(self) -> None:
        if self.temporary_root is not None:
            await asyncio.to_thread(_remove_tree, self.temporary_root)


def _remove_tree(path: Path) -> None:
    """Remove a checkout, including read-only git object files on Windows."""

    def _on_error(function: Any, name: str, _error: BaseException) -> None:
        try:
            os.chmod(name, stat.S_IWRITE)
            function(name)
        except OSError:
            pass

    shutil.rmtree(path, onexc=_on_error)


def _git_environment() -> dict[str, str]:
    environment = os.environ.copy()
    environment.update(
        {
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_ASKPASS": "",
        }
    )
    environment.setdefault("GIT_SSH_COMMAND", "ssh -oBatchMode=yes")
    return environment


async def _run_git(
    arguments: list[str],
    *,
    timeout_seconds: int,
    cwd: Path | None = None,
) -> str:
    try:
        process = await asyncio.create_subprocess_exec(
            "git",
            *arguments,
            cwd=str(cwd) if cwd is not None else None,
            env=_git_environment(),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
    except OSError as exc:
        raise WorkspaceError("Unable to start git") from exc

    try:
        stdout, _stderr = await asyncio.wait_for(
            process.communicate(),
            timeout=timeout_seconds,
        )
    except TimeoutError as exc:
        try:
            process.kill()
        except ProcessLookupError:
            pass
        await process.communicate()
        raise WorkspaceError("Git command timed out") from exc

    if process.returncode != 0:
        # Never include stderr: it can contain URLs, tokens, or local paths.
        raise WorkspaceError(f"Git command failed with exit code {process.returncode}")
    return stdout.decode("utf-8", errors="replace").strip()


def _workspace_base(settings: ServiceSettings, tenant_id: Any, scan_job_id: Any) -> Path:
    root = settings.workspace_root.expanduser().resolve()
    base = (root / str(tenant_id) / str(scan_job_id)).resolve()
    try:
        base.relative_to(root)
    except ValueError as exc:
        raise WorkspaceError("Workspace path escapes WORKSPACE_ROOT") from exc
    return base


async def _clone(
    settings: ServiceSettings,
    *,
    clone_url: str,
    commit_sha: str,
    target: Path,
) -> None:
    if not _SHA.match(commit_sha):
        raise WorkspaceError("Invalid commit SHA")

    await asyncio.to_thread(target.parent.mkdir, parents=True, exist_ok=True)
    await _run_git(
        ["clone", "--quiet", "--no-checkout", clone_url, str(target)],
        timeout_seconds=settings.git_timeout_seconds,
    )
    await _run_git(
        ["-C", str(target), "checkout", "--quiet", "--detach", commit_sha],
        timeout_seconds=settings.git_timeout_seconds,
    )
    head = await _run_git(
        ["-C", str(target), "rev-parse", "--verify", "HEAD"],
        timeout_seconds=settings.git_timeout_seconds,
    )
    if not head.lower().startswith(commit_sha.lower()):
        raise WorkspaceError("Cloned commit does not match the queued commit")


async def prepare_workspace(
    settings: ServiceSettings,
    *,
    tenant_id: Any,
    scan_job_id: Any,
    repository: Repository,
    commit_sha: str,
) -> PreparedWorkspace:
    """Return a checkout for one job, cloning it when a clone URL is configured."""
    if repository.clone_url:
        clone_url = validate_clone_url(
            repository.clone_url,
            allow_local=settings.allow_local_git,
            allow_insecure=settings.allow_insecure_git,
        )
        base = _workspace_base(settings, tenant_id, scan_job_id)
        # A retry may find a partial checkout from a previous attempt.
        await asyncio.to_thread(_remove_tree, base)
        target = base / "repo"
        try:
            await _clone(settings, clone_url=clone_url, commit_sha=commit_sha, target=target)
        except Exception:
            await asyncio.to_thread(_remove_tree, base)
            raise
        return PreparedWorkspace(root=target, temporary_root=base)

    if not repository.source_path:
        raise WorkspaceError("Repository has neither a source path nor a clone URL")
    return PreparedWorkspace(root=settings.resolve_scan_path(repository.source_path))


__all__ = [
    "InvalidCloneUrlError",
    "PreparedWorkspace",
    "WorkspaceError",
    "prepare_workspace",
    "validate_clone_url",
]
