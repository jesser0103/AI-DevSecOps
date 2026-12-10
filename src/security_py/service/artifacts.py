"""Artifact storage for scan outputs.

SARIF and SBOM documents are kept out of PostgreSQL. The database stores an
immutable descriptor (digest, size, media type, storage key) while the bytes
live in a filesystem directory or an S3-compatible bucket.

The filesystem backend is the default for local deployments and tests. The S3
backend uses the standard boto3 credential chain, so operators can rely on
instance roles or environment variables instead of putting secrets in service
configuration.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, Protocol, runtime_checkable

from .config import ServiceSettings

ARTIFACT_KINDS = frozenset({"sarif", "sbom"})
_EXTENSIONS = {"sarif": "sarif.json", "sbom": "sbom.json"}


class ArtifactError(RuntimeError):
    """Raised when an artifact cannot be stored or retrieved."""


class ArtifactTooLargeError(ArtifactError):
    """Raised when an artifact exceeds the configured size limit."""


class ArtifactNotFoundError(ArtifactError):
    """Raised when an artifact key has no stored content."""


@dataclass(frozen=True)
class StoredArtifact:
    """Result of writing one artifact blob."""

    key: str
    digest: str
    size_bytes: int
    media_type: str


@runtime_checkable
class ArtifactStore(Protocol):
    """Minimal async object-storage interface."""

    async def put(self, key: str, data: bytes, *, media_type: str) -> None:
        """Store bytes under ``key``, replacing any existing content."""

    async def get(self, key: str) -> bytes:
        """Return bytes for ``key`` or raise :class:`ArtifactNotFoundError`."""

    async def delete(self, key: str) -> None:
        """Remove ``key``; missing content is not an error."""


def digest_bytes(data: bytes) -> str:
    """Return the canonical digest for an artifact payload."""
    return f"sha256:{hashlib.sha256(data).hexdigest()}"


def canonical_json_bytes(value: Any) -> bytes:
    """Serialize JSON-compatible data deterministically."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def artifact_storage_key(
    *,
    tenant_id: Any,
    repository_id: Any,
    scan_job_id: Any,
    kind: str,
    digest: str,
) -> str:
    """Build a tenant-scoped, collision-free storage key."""
    if kind not in ARTIFACT_KINDS:
        raise ArtifactError(f"Unsupported artifact kind: {kind!r}")
    digest_hex = digest.removeprefix("sha256:")
    if len(digest_hex) != 64 or any(
        character not in "0123456789abcdef" for character in digest_hex
    ):
        raise ArtifactError("Artifact digest must be a lowercase SHA-256 value")
    return (
        f"tenants/{tenant_id}/repositories/{repository_id}/scans/{scan_job_id}/"
        f"{kind}/{digest_hex}.{_EXTENSIONS[kind]}"
    )


def _safe_parts(key: str) -> tuple[str, ...]:
    if not key or key.startswith(("/", "\\")):
        raise ArtifactError("Artifact key must be relative")
    parts = PurePosixPath(key).parts
    if not parts or any(part in {"", ".", ".."} for part in parts):
        raise ArtifactError("Artifact key contains an unsafe path segment")
    if any(":" in part or "\\" in part for part in parts):
        raise ArtifactError("Artifact key contains an unsafe path segment")
    return parts


class FilesystemArtifactStore:
    """Store artifacts under a confined local directory."""

    def __init__(self, root: Path) -> None:
        self.root = root.expanduser().resolve()
        self.root.mkdir(parents=True, exist_ok=True)

    def _path(self, key: str) -> Path:
        target = self.root.joinpath(*_safe_parts(key)).resolve()
        try:
            target.relative_to(self.root)
        except ValueError as exc:
            raise ArtifactError("Artifact key escapes the artifact root") from exc
        return target

    async def put(self, key: str, data: bytes, *, media_type: str) -> None:
        target = self._path(key)

        def _write() -> None:
            target.parent.mkdir(parents=True, exist_ok=True)
            temporary = target.with_name(target.name + f".{id(data):x}.tmp")
            try:
                temporary.write_bytes(data)
                temporary.replace(target)
            finally:
                temporary.unlink(missing_ok=True)

        await asyncio.to_thread(_write)

    async def get(self, key: str) -> bytes:
        target = self._path(key)
        try:
            return await asyncio.to_thread(target.read_bytes)
        except FileNotFoundError as exc:
            raise ArtifactNotFoundError(f"Artifact not found: {key}") from exc

    async def delete(self, key: str) -> None:
        target = self._path(key)
        await asyncio.to_thread(target.unlink, missing_ok=True)


class S3ArtifactStore:
    """Store artifacts in an S3-compatible bucket."""

    def __init__(
        self,
        *,
        bucket: str,
        prefix: str = "",
        endpoint_url: str | None = None,
        region: str | None = None,
    ) -> None:
        try:
            import boto3  # type: ignore[import-untyped]
        except ImportError as exc:  # pragma: no cover - configuration error
            raise ArtifactError(
                "S3 artifact storage requires boto3; install the service extra"
            ) from exc
        self.bucket = bucket
        self.prefix = prefix.strip("/")
        self._client = boto3.client(
            "s3",
            endpoint_url=endpoint_url,
            region_name=region,
        )

    def _key(self, key: str) -> str:
        _safe_parts(key)
        return f"{self.prefix}/{key}" if self.prefix else key

    async def put(self, key: str, data: bytes, *, media_type: str) -> None:
        await asyncio.to_thread(
            self._client.put_object,
            Bucket=self.bucket,
            Key=self._key(key),
            Body=data,
            ContentType=media_type,
        )

    async def get(self, key: str) -> bytes:
        try:
            response = await asyncio.to_thread(
                self._client.get_object,
                Bucket=self.bucket,
                Key=self._key(key),
            )
            return await asyncio.to_thread(response["Body"].read)
        except self._client.exceptions.NoSuchKey as exc:
            raise ArtifactNotFoundError(f"Artifact not found: {key}") from exc

    async def delete(self, key: str) -> None:
        await asyncio.to_thread(
            self._client.delete_object,
            Bucket=self.bucket,
            Key=self._key(key),
        )


def create_artifact_store(settings: ServiceSettings) -> ArtifactStore:
    """Build the configured artifact backend."""
    if settings.artifact_backend == "s3":
        if not settings.s3_bucket:
            raise ArtifactError("S3 artifact storage requires SECURITY_SERVICE_S3_BUCKET")
        return S3ArtifactStore(
            bucket=settings.s3_bucket,
            prefix=settings.s3_prefix,
            endpoint_url=settings.s3_endpoint_url,
            region=settings.s3_region,
        )
    return FilesystemArtifactStore(settings.artifact_root)


__all__ = [
    "ARTIFACT_KINDS",
    "ArtifactError",
    "ArtifactNotFoundError",
    "ArtifactStore",
    "ArtifactTooLargeError",
    "FilesystemArtifactStore",
    "S3ArtifactStore",
    "StoredArtifact",
    "artifact_storage_key",
    "canonical_json_bytes",
    "create_artifact_store",
    "digest_bytes",
]
