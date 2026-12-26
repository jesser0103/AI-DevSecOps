"""Encrypted, verified offsite copies of PostgreSQL backup archives.

The offsite copy path is opt-in and only used by development/staging overlays
that explicitly enable the ``offsite-backup`` component. Production keeps its
provider-managed PostgreSQL backups and point-in-time recovery.

Archives are verified against the ``.sha256`` sidecar written by the backup
Job, encrypted client-side with AES-256-GCM using a key supplied separately
from the archive (never written to the encrypted object, manifest, logs, or
object metadata), uploaded to a separate bucket/prefix, downloaded again, and
verified byte-for-byte before being counted as successful.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import re
import shutil
import struct
import tempfile
from contextlib import suppress
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

FORMAT_MAGIC = b"AIDAOFFSITE1\n"
FORMAT_NAME = "aida-offsite-backup-v1"
DEFAULT_CHUNK_SIZE = 1024 * 1024
MAX_CHUNK_SIZE = 8 * 1024 * 1024
_KEY_SIZE = 32
_SALT_SIZE = 12
_NONCE_SIZE = 12
_TAG_SIZE = 16
_HEADER = struct.Struct(">13s12sIQ")
_LENGTH = struct.Struct(">I")
_SHA256_HEX = re.compile(r"^[0-9a-f]{64}$")
_SIDECAR = re.compile(r"^([0-9a-f]{64})  ([^\r\n]+)$")
_ARCHIVE = re.compile(r"^aida-[A-Za-z0-9._-]+\.dump$")
_MAX_MANIFEST_BYTES = 64 * 1024


class OffsiteBackupError(RuntimeError):
    """Raised when an offsite copy cannot be verified."""


@dataclass(frozen=True)
class OffsiteSettings:
    """Runtime configuration for one offsite-copy run."""

    bucket: str
    key: bytes = field(repr=False)
    prefix: str = "postgres-backups"
    endpoint_url: str | None = None
    region: str = "us-east-1"
    archive_dir: Path = Path("/backups")
    scratch_dir: Path = Path("/scratch")
    chunk_size: int = DEFAULT_CHUNK_SIZE

    @classmethod
    def from_env(
        cls,
        *,
        archive_dir: Path | None = None,
        scratch_dir: Path | None = None,
    ) -> OffsiteSettings:
        """Read offsite settings from dedicated environment variables.

        Database URLs, JWT secrets, and service bearer tokens are deliberately
        not required or accepted by this command.
        """
        bucket = os.environ.get("AIDA_OFFSITE_S3_BUCKET", "").strip()
        if not bucket:
            raise OffsiteBackupError("AIDA_OFFSITE_S3_BUCKET is required")
        raw_key = os.environ.get("OFFSITE_BACKUP_ENCRYPTION_KEY", "")
        if not raw_key.strip():
            raise OffsiteBackupError("OFFSITE_BACKUP_ENCRYPTION_KEY is required")
        prefix = os.environ.get("AIDA_OFFSITE_S3_PREFIX", "postgres-backups")
        endpoint_url = os.environ.get("AIDA_OFFSITE_S3_ENDPOINT_URL", "").strip() or None
        region = os.environ.get("AIDA_OFFSITE_S3_REGION", "us-east-1").strip() or "us-east-1"
        settings = cls(
            bucket=bucket,
            key=decode_key(raw_key),
            prefix=prefix,
            endpoint_url=endpoint_url,
            region=region,
            archive_dir=archive_dir or Path("/backups"),
            scratch_dir=scratch_dir or Path("/scratch"),
        )
        settings.validate()
        return settings

    def validate(self) -> None:
        """Reject unsafe or incomplete offsite settings."""
        if not self.bucket.strip():
            raise OffsiteBackupError("Offsite bucket name must not be empty")
        if len(self.key) != _KEY_SIZE:
            raise OffsiteBackupError("Offsite encryption key must be 32 bytes")
        if self.prefix.startswith("/") or "\\" in self.prefix:
            raise OffsiteBackupError("Offsite prefix must be a relative POSIX path")
        if self.prefix:
            parts = self.prefix.strip("/").split("/")
            if any(part in {"", ".", ".."} for part in parts):
                raise OffsiteBackupError("Offsite prefix contains an unsafe path segment")
        if self.endpoint_url is not None and not self.endpoint_url.startswith(
            ("https://", "http://")
        ):
            raise OffsiteBackupError("Offsite endpoint URL must use http(s)")
        if not self.region.strip():
            raise OffsiteBackupError("Offsite region must not be empty")
        if not 1 <= self.chunk_size <= MAX_CHUNK_SIZE:
            raise OffsiteBackupError("Offsite chunk size is out of range")


@dataclass(frozen=True)
class EncryptionResult:
    """Digests and sizes for an encrypted archive."""

    plaintext_sha256: str
    plaintext_size_bytes: int
    ciphertext_sha256: str
    ciphertext_size_bytes: int


@dataclass(frozen=True)
class VerifiedEncryptedArchive:
    """Integrity result after decrypting and hashing an encrypted archive."""

    plaintext_sha256: str
    plaintext_size_bytes: int
    ciphertext_sha256: str
    ciphertext_size_bytes: int


@dataclass(frozen=True)
class OffsiteArchiveResult:
    """Outcome for one archive; never contains key or credential material."""

    archive: str
    status: str
    error: str | None = None


@dataclass(frozen=True)
class OffsiteReport:
    """Failure-accounted summary of one offsite-copy pass."""

    scanned: int
    uploaded: int
    verified: int
    failed: int
    results: tuple[OffsiteArchiveResult, ...]

    @property
    def ok(self) -> bool:
        return self.scanned > 0 and self.failed == 0 and self.verified == self.scanned

    def to_dict(self) -> dict[str, Any]:
        return {
            "scanned": self.scanned,
            "uploaded": self.uploaded,
            "verified": self.verified,
            "failed": self.failed,
            "ok": self.ok,
            "results": [
                {
                    "archive": item.archive,
                    "status": item.status,
                    **({"error": item.error} if item.error is not None else {}),
                }
                for item in self.results
            ],
        }


class OffsiteObjectClient(Protocol):
    """Minimal synchronous object-store interface used for verification."""

    def put_file(self, key: str, path: Path) -> None: ...

    def put_bytes(self, key: str, data: bytes) -> None: ...

    def get_file(self, key: str, path: Path) -> None: ...

    def get_bytes(self, key: str) -> bytes: ...

    def delete_object(self, key: str) -> None: ...


class S3OffsiteClient:
    """S3-compatible client using the standard boto3 credential chain."""

    def __init__(self, *, bucket: str, endpoint_url: str | None, region: str) -> None:
        try:
            import boto3  # type: ignore[import-untyped]
            from botocore.config import Config  # type: ignore[import-untyped]
        except ImportError as exc:  # pragma: no cover - dependency error
            raise OffsiteBackupError(
                "Offsite backup requires boto3; install the service extra"
            ) from exc
        self.bucket = bucket
        self._client = boto3.client(
            "s3",
            endpoint_url=endpoint_url,
            region_name=region,
            config=Config(
                s3={"addressing_style": "path"},
                retries={"max_attempts": 3, "mode": "standard"},
            ),
        )

    def put_file(self, key: str, path: Path) -> None:
        self._client.upload_file(
            str(path),
            self.bucket,
            key,
            ExtraArgs={"ContentType": "application/octet-stream"},
        )

    def put_bytes(self, key: str, data: bytes) -> None:
        self._client.put_object(
            Bucket=self.bucket,
            Key=key,
            Body=data,
            ContentType="application/json",
        )

    def get_file(self, key: str, path: Path) -> None:
        self._client.download_file(self.bucket, key, str(path))

    def get_bytes(self, key: str) -> bytes:
        response = self._client.get_object(Bucket=self.bucket, Key=key)
        body = response["Body"]
        try:
            data: bytes = body.read(_MAX_MANIFEST_BYTES + 1)
        finally:
            body.close()
        if len(data) > _MAX_MANIFEST_BYTES:
            raise OffsiteBackupError("Offsite manifest is too large")
        return data

    def delete_object(self, key: str) -> None:
        self._client.delete_object(Bucket=self.bucket, Key=key)


def decode_key(raw: str) -> bytes:
    """Decode a base64-encoded 32-byte operator-managed AES key."""
    text = raw.strip()
    if not text:
        raise OffsiteBackupError("Offsite encryption key is empty")
    try:
        key = base64.b64decode(text.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError, ValueError):
        raise OffsiteBackupError("Offsite encryption key must be base64") from None
    if len(key) != _KEY_SIZE:
        raise OffsiteBackupError("Offsite encryption key must decode to 32 bytes")
    return key


def _sha256_file(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


def verify_archive_sidecar(archive: Path) -> str:
    """Verify an archive against its ``.sha256`` sidecar and return its digest."""
    if archive.name != Path(archive.name).name or not _ARCHIVE.fullmatch(archive.name):
        raise OffsiteBackupError("Archive name is invalid")
    try:
        stat = archive.stat()
    except OSError:
        raise OffsiteBackupError("Archive is missing or unreadable") from None
    if not archive.is_file() or stat.st_size <= 0:
        raise OffsiteBackupError("Archive is empty or not a regular file")

    sidecar = archive.with_name(archive.name + ".sha256")
    try:
        sidecar_text = sidecar.read_text(encoding="ascii")
    except (OSError, UnicodeDecodeError):
        raise OffsiteBackupError("Checksum sidecar is missing or invalid") from None
    lines = sidecar_text.splitlines()
    if len(lines) != 1:
        raise OffsiteBackupError("Checksum sidecar must contain exactly one line")
    match = _SIDECAR.fullmatch(lines[0])
    if match is None or match.group(2) != archive.name:
        raise OffsiteBackupError("Checksum sidecar does not match the archive")
    expected = match.group(1)
    if not _SHA256_HEX.fullmatch(expected):
        raise OffsiteBackupError("Checksum sidecar digest is invalid")
    actual = _sha256_file(archive)
    if actual != expected:
        raise OffsiteBackupError("Archive SHA-256 does not match its sidecar")
    return expected


def _validate_key(key: bytes) -> None:
    if len(key) != _KEY_SIZE:
        raise OffsiteBackupError("Offsite encryption key must be 32 bytes")


def _nonce(salt: bytes, counter: int) -> bytes:
    return salt + struct.pack(">I", counter)


def encrypt_archive(
    source: Path,
    destination: Path,
    key: bytes,
    *,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> EncryptionResult:
    """Encrypt an archive with chunked AES-256-GCM into ``destination``."""
    _validate_key(key)
    if not 1 <= chunk_size <= MAX_CHUNK_SIZE:
        raise OffsiteBackupError("Offsite chunk size is out of range")
    try:
        plaintext_size = source.stat().st_size
    except OSError:
        raise OffsiteBackupError("Archive is missing or unreadable") from None
    if plaintext_size <= 0:
        raise OffsiteBackupError("Archive is empty")

    salt = os.urandom(_SALT_SIZE)
    header = _HEADER.pack(FORMAT_MAGIC, salt, chunk_size, plaintext_size)
    cipher = AESGCM(key)
    plaintext_hasher = hashlib.sha256()
    ciphertext_hasher = hashlib.sha256()
    destination.parent.mkdir(parents=True, exist_ok=True)

    with source.open("rb") as reader, destination.open("wb") as writer:
        writer.write(header)
        ciphertext_hasher.update(header)
        counter = 0
        remaining = plaintext_size
        while remaining > 0:
            plaintext = reader.read(min(chunk_size, remaining))
            if not plaintext:
                raise OffsiteBackupError("Archive ended before its recorded size")
            plaintext_hasher.update(plaintext)
            nonce = _nonce(salt, counter)
            aad = header + struct.pack(">I", counter)
            encrypted = cipher.encrypt(nonce, plaintext, aad)
            length = _LENGTH.pack(len(encrypted))
            writer.write(length)
            writer.write(encrypted)
            ciphertext_hasher.update(length)
            ciphertext_hasher.update(encrypted)
            counter += 1
            remaining -= len(plaintext)
        if reader.read(1):
            raise OffsiteBackupError("Archive grew while being encrypted")
        writer.flush()
        os.fsync(writer.fileno())

    ciphertext_size = destination.stat().st_size
    if ciphertext_hasher.hexdigest() != _sha256_file(destination):
        raise OffsiteBackupError("Encrypted archive digest mismatch")
    return EncryptionResult(
        plaintext_sha256=plaintext_hasher.hexdigest(),
        plaintext_size_bytes=plaintext_size,
        ciphertext_sha256=ciphertext_hasher.hexdigest(),
        ciphertext_size_bytes=ciphertext_size,
    )


def verify_encrypted_archive(source: Path, key: bytes) -> VerifiedEncryptedArchive:
    """Authenticate and hash an encrypted archive without writing plaintext."""
    _validate_key(key)
    cipher = AESGCM(key)
    cipher_hasher = hashlib.sha256()
    plaintext_hasher = hashlib.sha256()
    try:
        ciphertext_size = source.stat().st_size
    except OSError:
        raise OffsiteBackupError("Encrypted archive is missing or unreadable") from None
    if ciphertext_size <= _HEADER.size:
        raise OffsiteBackupError("Encrypted archive is truncated")

    with source.open("rb") as reader:
        header = reader.read(_HEADER.size)
        cipher_hasher.update(header)
        if len(header) != _HEADER.size:
            raise OffsiteBackupError("Encrypted archive is truncated")
        magic, salt, chunk_size, plaintext_size = _HEADER.unpack(header)
        if magic != FORMAT_MAGIC:
            raise OffsiteBackupError("Encrypted archive has an unsupported format")
        if not 1 <= chunk_size <= MAX_CHUNK_SIZE or plaintext_size <= 0:
            raise OffsiteBackupError("Encrypted archive header is invalid")

        counter = 0
        remaining = plaintext_size
        while remaining > 0:
            raw_length = reader.read(_LENGTH.size)
            cipher_hasher.update(raw_length)
            if len(raw_length) != _LENGTH.size:
                raise OffsiteBackupError("Encrypted archive is truncated")
            (encrypted_length,) = _LENGTH.unpack(raw_length)
            expected_plaintext = min(chunk_size, remaining)
            if encrypted_length != expected_plaintext + _TAG_SIZE:
                raise OffsiteBackupError("Encrypted archive chunk length is invalid")
            ciphertext = reader.read(encrypted_length)
            cipher_hasher.update(ciphertext)
            if len(ciphertext) != encrypted_length:
                raise OffsiteBackupError("Encrypted archive is truncated")
            nonce = _nonce(salt, counter)
            aad = header + struct.pack(">I", counter)
            try:
                plaintext = cipher.decrypt(nonce, ciphertext, aad)
            except InvalidTag:
                raise OffsiteBackupError("Encrypted archive failed authentication") from None
            if len(plaintext) != expected_plaintext:
                raise OffsiteBackupError("Encrypted archive plaintext length is invalid")
            plaintext_hasher.update(plaintext)
            counter += 1
            remaining -= len(plaintext)
        if reader.read(1):
            raise OffsiteBackupError("Encrypted archive has trailing data")

    return VerifiedEncryptedArchive(
        plaintext_sha256=plaintext_hasher.hexdigest(),
        plaintext_size_bytes=plaintext_size,
        ciphertext_sha256=cipher_hasher.hexdigest(),
        ciphertext_size_bytes=ciphertext_size,
    )


def _manifest(archive: str, encryption: EncryptionResult) -> dict[str, Any]:
    return {
        "format": FORMAT_NAME,
        "archive": archive,
        "plaintext_sha256": encryption.plaintext_sha256,
        "plaintext_size_bytes": encryption.plaintext_size_bytes,
        "ciphertext_sha256": encryption.ciphertext_sha256,
        "ciphertext_size_bytes": encryption.ciphertext_size_bytes,
        "encryption": "AES-256-GCM-chunked",
        "created_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
    }


def _manifest_bytes(manifest: dict[str, Any]) -> bytes:
    return json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _parse_manifest(data: bytes, archive: str) -> dict[str, Any]:
    try:
        value = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise OffsiteBackupError("Offsite manifest is not valid JSON") from None
    if not isinstance(value, dict):
        raise OffsiteBackupError("Offsite manifest must be a JSON object")
    required = {
        "format",
        "archive",
        "plaintext_sha256",
        "plaintext_size_bytes",
        "ciphertext_sha256",
        "ciphertext_size_bytes",
        "encryption",
        "created_at",
    }
    if set(value) != required:
        raise OffsiteBackupError("Offsite manifest fields are invalid")
    if value.get("format") != FORMAT_NAME or value.get("archive") != archive:
        raise OffsiteBackupError("Offsite manifest does not belong to the archive")
    if value.get("encryption") != "AES-256-GCM-chunked":
        raise OffsiteBackupError("Offsite manifest encryption label is invalid")
    for key in ("plaintext_sha256", "ciphertext_sha256"):
        digest = value.get(key)
        if not isinstance(digest, str) or not _SHA256_HEX.fullmatch(digest):
            raise OffsiteBackupError("Offsite manifest digest is invalid")
    for key in ("plaintext_size_bytes", "ciphertext_size_bytes"):
        size = value.get(key)
        if not isinstance(size, int) or isinstance(size, bool) or size <= 0:
            raise OffsiteBackupError("Offsite manifest size is invalid")
    return value


def _object_keys(settings: OffsiteSettings, archive_name: str) -> tuple[str, str]:
    prefix = settings.prefix.strip("/")
    base = f"{prefix}/{archive_name}" if prefix else archive_name
    return f"{base}.enc", f"{base}.json"


def _sanitize_failure(exc: Exception) -> str:
    if isinstance(exc, OffsiteBackupError):
        return str(exc)[:200]
    # Never copy cloud SDK exception messages: they can contain endpoint or
    # request details and are not needed for failure accounting.
    return f"unexpected {type(exc).__name__}"


def _process_archive(
    archive: Path,
    *,
    settings: OffsiteSettings,
    client: OffsiteObjectClient,
    work_dir: Path,
) -> OffsiteArchiveResult:
    encrypted_path = work_dir / f"{archive.name}.enc"
    verify_path = work_dir / f"{archive.name}.verify.enc"
    encrypted_key, manifest_key = _object_keys(settings, archive.name)
    uploaded = False
    try:
        expected_sha = verify_archive_sidecar(archive)
        encryption = encrypt_archive(
            archive,
            encrypted_path,
            settings.key,
            chunk_size=settings.chunk_size,
        )
        if encryption.plaintext_sha256 != expected_sha:
            raise OffsiteBackupError("Encrypted archive digest differs from sidecar")
        manifest = _manifest(archive.name, encryption)
        manifest_bytes = _manifest_bytes(manifest)

        client.put_file(encrypted_key, encrypted_path)
        uploaded = True
        client.put_bytes(manifest_key, manifest_bytes)

        client.get_file(encrypted_key, verify_path)
        remote_manifest = _parse_manifest(client.get_bytes(manifest_key), archive.name)
        if remote_manifest != manifest:
            raise OffsiteBackupError("Remote offsite manifest does not match uploaded data")
        verified = verify_encrypted_archive(verify_path, settings.key)
        if (
            verified.plaintext_sha256 != expected_sha
            or verified.plaintext_size_bytes != encryption.plaintext_size_bytes
            or verified.ciphertext_sha256 != encryption.ciphertext_sha256
            or verified.ciphertext_size_bytes != encryption.ciphertext_size_bytes
        ):
            raise OffsiteBackupError("Downloaded offsite archive failed verification")
        return OffsiteArchiveResult(archive=archive.name, status="verified")
    except Exception as exc:  # noqa: BLE001 - every archive failure is accounted for
        if uploaded:
            for key in (encrypted_key, manifest_key):
                with suppress(Exception):  # cleanup is best effort
                    client.delete_object(key)
        return OffsiteArchiveResult(
            archive=archive.name,
            status="failed",
            error=_sanitize_failure(exc),
        )


def run_offsite_backup(
    settings: OffsiteSettings,
    *,
    client: OffsiteObjectClient | None = None,
) -> OffsiteReport:
    """Copy every verified archive offsite and verify the uploaded bytes."""
    settings.validate()
    if not settings.archive_dir.is_dir():
        raise OffsiteBackupError("Archive directory does not exist")
    archives = sorted(
        (
            path
            for path in settings.archive_dir.iterdir()
            if path.is_file() and _ARCHIVE.fullmatch(path.name)
        ),
        key=lambda path: path.name,
    )
    if not archives:
        raise OffsiteBackupError("No verified backup archives found")
    settings.scratch_dir.mkdir(parents=True, exist_ok=True)
    object_client = client or S3OffsiteClient(
        bucket=settings.bucket,
        endpoint_url=settings.endpoint_url,
        region=settings.region,
    )

    results: list[OffsiteArchiveResult] = []
    uploaded = 0
    verified = 0
    failed = 0
    for archive in archives:
        work_dir = Path(tempfile.mkdtemp(prefix="aida-offsite-", dir=settings.scratch_dir))
        try:
            result = _process_archive(
                archive,
                settings=settings,
                client=object_client,
                work_dir=work_dir,
            )
        finally:
            shutil.rmtree(work_dir, ignore_errors=True)
        results.append(result)
        if result.status == "verified":
            uploaded += 1
            verified += 1
        else:
            failed += 1

    return OffsiteReport(
        scanned=len(archives),
        uploaded=uploaded,
        verified=verified,
        failed=failed,
        results=tuple(results),
    )


__all__ = [
    "DEFAULT_CHUNK_SIZE",
    "FORMAT_MAGIC",
    "FORMAT_NAME",
    "OffsiteArchiveResult",
    "OffsiteBackupError",
    "OffsiteObjectClient",
    "OffsiteReport",
    "OffsiteSettings",
    "S3OffsiteClient",
    "decode_key",
    "encrypt_archive",
    "run_offsite_backup",
    "verify_archive_sidecar",
    "verify_encrypted_archive",
]
