"""Scan execution sandboxes.

The process backend runs the scanner in a worker thread, matching the original
Phase 4 behaviour. The Docker backend runs a separate, networkless container with
a read-only workspace, dropped capabilities, and resource limits. Operators
should use the Docker backend for untrusted repositories.
"""

from __future__ import annotations

import asyncio
import json
import os
import time
import uuid
from dataclasses import replace
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from .config import ServiceSettings
from .evidence import derive_decision, severity_counts
from .scanning import ScanOutcome, scan_path


class SandboxError(RuntimeError):
    """Raised when a sandboxed scan cannot complete."""


@runtime_checkable
class Sandbox(Protocol):
    """Run one scan over an isolated workspace."""

    async def scan(self, root: Path) -> ScanOutcome:
        """Return a scan outcome for ``root``."""


class ProcessSandbox:
    """Run the scanner inside the worker process (trusted checkouts only)."""

    def __init__(self, settings: ServiceSettings) -> None:
        self._max_file_bytes = settings.max_source_file_bytes

    async def scan(self, root: Path) -> ScanOutcome:
        return await asyncio.to_thread(
            scan_path,
            root,
            max_file_bytes=self._max_file_bytes,
        )


def parse_scan_outcome(payload: Any) -> ScanOutcome:
    """Validate a sandbox result and re-derive its decision host-side."""
    if not isinstance(payload, dict):
        raise SandboxError("Sandbox output must be a JSON object")

    findings_value = payload.get("findings")
    if not isinstance(findings_value, list) or not all(
        isinstance(finding, dict) for finding in findings_value
    ):
        raise SandboxError("Sandbox findings must be a list of objects")
    findings: list[dict[str, Any]] = [dict(finding) for finding in findings_value]

    sarif = payload.get("sarif")
    if not isinstance(sarif, dict):
        raise SandboxError("Sandbox SARIF must be an object")

    source_tree_digest = payload.get("source_tree_digest")
    if not isinstance(source_tree_digest, str) or not source_tree_digest.startswith("sha256:"):
        raise SandboxError("Sandbox source tree digest is invalid")

    files_scanned = payload.get("files_scanned", 0)
    if not isinstance(files_scanned, int) or isinstance(files_scanned, bool) or files_scanned < 0:
        raise SandboxError("Sandbox files_scanned must be a non-negative integer")

    duration = payload.get("scan_duration_ms", 0.0)
    if not isinstance(duration, (int, float)) or isinstance(duration, bool) or duration < 0:
        duration = 0.0

    return ScanOutcome(
        files_scanned=files_scanned,
        findings=findings,
        sarif=sarif,
        source_tree_digest=source_tree_digest,
        decision=derive_decision(findings),
        counts=severity_counts(findings),
        scan_duration_ms=float(duration),
    )


class DockerSandbox:
    """Run the scanner in a locked-down, networkless container."""

    def __init__(self, settings: ServiceSettings) -> None:
        if not settings.sandbox_image:
            raise SandboxError("Docker sandbox requires SANDBOX_IMAGE")
        self._image = settings.sandbox_image
        self._timeout = settings.sandbox_timeout_seconds
        self._memory_mb = settings.sandbox_memory_mb
        self._cpus = settings.sandbox_cpus
        self._max_output_bytes = settings.sandbox_max_output_bytes
        self._max_file_bytes = settings.max_source_file_bytes

    def command(self, root: Path, *, name: str | None = None) -> list[str]:
        """Build the hardened ``docker run`` invocation for one workspace."""
        container = name or f"aida-scan-{uuid.uuid4().hex}"
        getuid = getattr(os, "getuid", None)
        getgid = getattr(os, "getgid", None)
        user = f"{getuid()}:{getgid()}" if callable(getuid) and callable(getgid) else "65532:65532"
        return [
            "docker",
            "run",
            "--rm",
            "--name",
            container,
            "--pull",
            "never",
            "--network",
            "none",
            "--read-only",
            "--tmpfs",
            "/tmp:rw,noexec,nosuid,size=64m",
            "--memory",
            f"{self._memory_mb}m",
            "--cpus",
            str(self._cpus),
            "--pids-limit",
            "128",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--user",
            user,
            "-e",
            "PYTHONDONTWRITEBYTECODE=1",
            "-v",
            f"{root}:/workspace:ro",
            "-w",
            "/workspace",
            self._image,
            "python",
            "-m",
            "security_py.service.scan_cli",
            "--root",
            "/workspace",
            "--max-file-bytes",
            str(self._max_file_bytes),
        ]

    async def scan(self, root: Path) -> ScanOutcome:
        if not root.is_dir():
            raise SandboxError("Scan workspace is not a directory")
        started = time.monotonic()
        process = await asyncio.create_subprocess_exec(
            *self.command(root),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            stdout, _stderr = await asyncio.wait_for(
                process.communicate(),
                timeout=self._timeout,
            )
        except TimeoutError as exc:
            try:
                process.kill()
            except ProcessLookupError:
                pass
            await process.communicate()
            raise SandboxError("Sandbox scan timed out") from exc

        if process.returncode != 0:
            # Stderr is deliberately discarded: it can contain source or paths.
            raise SandboxError(f"Sandbox exited with code {process.returncode}")
        if len(stdout) > self._max_output_bytes:
            raise SandboxError("Sandbox output exceeded the configured limit")
        try:
            payload = json.loads(stdout)
        except (ValueError, UnicodeDecodeError) as exc:
            raise SandboxError("Sandbox returned invalid JSON") from exc

        outcome = parse_scan_outcome(payload)
        return replace(
            outcome,
            scan_duration_ms=(time.monotonic() - started) * 1000.0,
        )


def create_sandbox(settings: ServiceSettings) -> Sandbox:
    """Build the configured scan sandbox."""
    if settings.sandbox_backend == "docker":
        return DockerSandbox(settings)
    return ProcessSandbox(settings)


__all__ = [
    "DockerSandbox",
    "ProcessSandbox",
    "Sandbox",
    "SandboxError",
    "create_sandbox",
    "parse_scan_outcome",
]
