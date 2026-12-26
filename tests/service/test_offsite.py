"""Offsite backup encryption, verification, and failure-accounting tests."""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

import pytest

from security_py.service import __main__ as admin_cli
from security_py.service.offsite import (
    FORMAT_MAGIC,
    OffsiteBackupError,
    OffsiteSettings,
    decode_key,
    encrypt_archive,
    run_offsite_backup,
    verify_archive_sidecar,
    verify_encrypted_archive,
)

TEST_KEY_BYTES = bytes(range(32))
TEST_KEY = base64.b64encode(TEST_KEY_BYTES).decode("ascii")


class MemoryObjectClient:
    """In-memory S3 stand-in with optional failure injection."""

    def __init__(self) -> None:
        self.objects: dict[str, bytes] = {}
        self.fail_put_file: bool = False
        self.fail_put_bytes: bool = False
        self.fail_get_file: bool = False
        self.fail_get_bytes: bool = False
        self.corrupt_download: bool = False
        self.deleted: list[str] = []

    def put_file(self, key: str, path: Path) -> None:
        if self.fail_put_file:
            raise RuntimeError("simulated upload failure with endpoint details")
        self.objects[key] = path.read_bytes()

    def put_bytes(self, key: str, data: bytes) -> None:
        if self.fail_put_bytes:
            raise RuntimeError("simulated manifest failure")
        self.objects[key] = data

    def get_file(self, key: str, path: Path) -> None:
        if self.fail_get_file:
            raise RuntimeError("simulated download failure")
        data = self.objects[key]
        if self.corrupt_download:
            data = data[:-1] + bytes([data[-1] ^ 0xFF])
        path.write_bytes(data)

    def get_bytes(self, key: str) -> bytes:
        if self.fail_get_bytes:
            raise RuntimeError("simulated manifest download failure")
        return self.objects[key]

    def delete_object(self, key: str) -> None:
        self.deleted.append(key)
        self.objects.pop(key, None)


def _archive(
    tmp_path: Path, name: str = "aida-20261225T021700Z.dump", payload: bytes = b""
) -> Path:
    archive_dir = tmp_path / "backups"
    archive_dir.mkdir(exist_ok=True)
    archive = archive_dir / name
    data = payload or (b"PGDMP-test-archive-" * 200)
    archive.write_bytes(data)
    digest = hashlib.sha256(data).hexdigest()
    (archive_dir / f"{name}.sha256").write_text(f"{digest}  {name}\n", encoding="ascii")
    return archive


def _settings(tmp_path: Path) -> OffsiteSettings:
    return OffsiteSettings(
        bucket="aida-offsite",
        key=TEST_KEY_BYTES,
        prefix="postgres-backups",
        archive_dir=tmp_path / "backups",
        scratch_dir=tmp_path / "scratch",
        chunk_size=128,
    )


def test_decode_key_requires_base64_32_bytes() -> None:
    assert decode_key(TEST_KEY) == TEST_KEY_BYTES
    for value in ("", "not-base64!!", base64.b64encode(b"short").decode()):
        with pytest.raises(OffsiteBackupError):
            decode_key(value)


def test_settings_validation_rejects_unsafe_values(tmp_path: Path) -> None:
    valid = {
        "bucket": "aida-offsite",
        "key": TEST_KEY_BYTES,
        "prefix": "postgres-backups",
        "endpoint_url": "https://s3.example.net",
        "region": "us-east-1",
        "archive_dir": tmp_path,
        "scratch_dir": tmp_path,
    }
    OffsiteSettings(**valid).validate()
    for override in (
        {"bucket": " "},
        {"key": b"short"},
        {"prefix": "/absolute"},
        {"prefix": "../escape"},
        {"endpoint_url": "ftp://example.net"},
        {"region": " "},
        {"chunk_size": 0},
        {"chunk_size": 64 * 1024 * 1024},
    ):
        with pytest.raises(OffsiteBackupError):
            OffsiteSettings(**{**valid, **override}).validate()


def test_settings_from_env_requires_bucket_and_key(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.delenv("AIDA_OFFSITE_S3_BUCKET", raising=False)
    monkeypatch.delenv("OFFSITE_BACKUP_ENCRYPTION_KEY", raising=False)
    with pytest.raises(OffsiteBackupError):
        OffsiteSettings.from_env(archive_dir=tmp_path, scratch_dir=tmp_path)

    monkeypatch.setenv("AIDA_OFFSITE_S3_BUCKET", "aida-offsite")
    with pytest.raises(OffsiteBackupError):
        OffsiteSettings.from_env(archive_dir=tmp_path, scratch_dir=tmp_path)

    monkeypatch.setenv("OFFSITE_BACKUP_ENCRYPTION_KEY", TEST_KEY)
    monkeypatch.setenv("AIDA_OFFSITE_S3_ENDPOINT_URL", "http://aida-object-store:9000")
    settings = OffsiteSettings.from_env(archive_dir=tmp_path, scratch_dir=tmp_path)
    assert settings.key == TEST_KEY_BYTES
    assert settings.prefix == "postgres-backups"
    assert settings.endpoint_url == "http://aida-object-store:9000"


def test_verify_archive_sidecar_accepts_valid_and_rejects_corruption(tmp_path: Path) -> None:
    archive = _archive(tmp_path)
    assert verify_archive_sidecar(archive) == hashlib.sha256(archive.read_bytes()).hexdigest()

    archive.write_bytes(archive.read_bytes() + b"tamper")
    with pytest.raises(OffsiteBackupError, match="does not match"):
        verify_archive_sidecar(archive)

    archive = _archive(tmp_path, "aida-20261225T021701Z.dump")
    (archive.parent / f"{archive.name}.sha256").unlink()
    with pytest.raises(OffsiteBackupError, match="sidecar is missing"):
        verify_archive_sidecar(archive)

    archive = _archive(tmp_path, "../aida-escape.dump")
    with pytest.raises(OffsiteBackupError, match="does not match"):
        verify_archive_sidecar(archive)

    invalid = tmp_path / "backups" / "other.dump"
    invalid.write_bytes(b"not a backup")
    with pytest.raises(OffsiteBackupError, match="name is invalid"):
        verify_archive_sidecar(invalid)


def test_encrypt_and_verify_roundtrip_without_storing_key(tmp_path: Path) -> None:
    archive = _archive(tmp_path, payload=bytes(range(256)) * 8)
    encrypted = tmp_path / "encrypted.bin"
    result = encrypt_archive(archive, encrypted, TEST_KEY_BYTES, chunk_size=128)
    assert result.plaintext_size_bytes == archive.stat().st_size
    assert result.ciphertext_size_bytes == encrypted.stat().st_size
    assert encrypted.read_bytes().startswith(FORMAT_MAGIC)
    assert TEST_KEY.encode() not in encrypted.read_bytes()
    assert TEST_KEY_BYTES not in encrypted.read_bytes()

    verified = verify_encrypted_archive(encrypted, TEST_KEY_BYTES)
    assert verified.plaintext_sha256 == result.plaintext_sha256
    assert verified.ciphertext_sha256 == result.ciphertext_sha256
    assert verified.plaintext_size_bytes == result.plaintext_size_bytes
    assert verified.ciphertext_size_bytes == result.ciphertext_size_bytes


def test_verify_encrypted_archive_rejects_tamper_truncation_and_trailing_data(
    tmp_path: Path,
) -> None:
    archive = _archive(tmp_path)
    encrypted = tmp_path / "encrypted.bin"
    encryption = encrypt_archive(archive, encrypted, TEST_KEY_BYTES, chunk_size=128)
    original = encrypted.read_bytes()

    corrupted = bytearray(original)
    corrupted[len(corrupted) // 2] ^= 0x01
    encrypted.write_bytes(bytes(corrupted))
    with pytest.raises(OffsiteBackupError, match="authentication|invalid"):
        verify_encrypted_archive(encrypted, TEST_KEY_BYTES)

    encrypted.write_bytes(original[:-1])
    with pytest.raises(OffsiteBackupError, match="truncated"):
        verify_encrypted_archive(encrypted, TEST_KEY_BYTES)

    encrypted.write_bytes(original + b"trailing")
    with pytest.raises(OffsiteBackupError, match="trailing data"):
        verify_encrypted_archive(encrypted, TEST_KEY_BYTES)

    encrypted.write_bytes(original)
    with pytest.raises(OffsiteBackupError, match="authentication"):
        verify_encrypted_archive(encrypted, bytes(32))

    encrypted.write_bytes(original[:4])
    with pytest.raises(OffsiteBackupError, match="truncated"):
        verify_encrypted_archive(encrypted, TEST_KEY_BYTES)

    assert encryption.plaintext_sha256 == hashlib.sha256(archive.read_bytes()).hexdigest()


def test_offsite_backup_uploads_verifies_and_cleans_scratch(tmp_path: Path) -> None:
    archive = _archive(tmp_path)
    archive_dir = tmp_path / "backups"
    # Extra files in the archive directory are ignored.
    (archive_dir / "notes.txt").write_text("not an archive", encoding="utf-8")
    client = MemoryObjectClient()

    report = run_offsite_backup(_settings(tmp_path), client=client)

    assert report.ok is True
    assert report.scanned == 1
    assert report.uploaded == 1
    assert report.verified == 1
    assert report.failed == 0
    assert report.results[0].status == "verified"
    assert list(client.objects) == [
        f"postgres-backups/{archive.name}.enc",
        f"postgres-backups/{archive.name}.json",
    ]
    manifest = json.loads(client.objects[f"postgres-backups/{archive.name}.json"])
    assert manifest["archive"] == archive.name
    assert manifest["plaintext_sha256"] == hashlib.sha256(archive.read_bytes()).hexdigest()
    assert "key" not in manifest
    assert TEST_KEY not in json.dumps(manifest)
    assert TEST_KEY not in report.to_dict().__repr__()
    assert list((tmp_path / "scratch").iterdir()) == []


def test_offsite_backup_reports_failed_upload_without_secret_details(tmp_path: Path) -> None:
    _archive(tmp_path)
    client = MemoryObjectClient()
    client.fail_put_file = True

    report = run_offsite_backup(_settings(tmp_path), client=client)

    assert report.ok is False
    assert report.scanned == 1
    assert report.uploaded == 0
    assert report.verified == 0
    assert report.failed == 1
    result = report.results[0]
    assert result.status == "failed"
    assert result.error == "unexpected RuntimeError"
    assert "endpoint" not in result.error
    assert TEST_KEY not in json.dumps(report.to_dict())
    assert client.objects == {}


def test_offsite_backup_cleans_up_when_verification_fails(tmp_path: Path) -> None:
    _archive(tmp_path)
    for attribute in ("fail_put_bytes", "fail_get_file", "fail_get_bytes", "corrupt_download"):
        client = MemoryObjectClient()
        setattr(client, attribute, True)

        report = run_offsite_backup(_settings(tmp_path), client=client)

        assert report.ok is False
        assert report.failed == 1
        assert report.results[0].status == "failed"
        assert client.objects == {}
        assert len(client.deleted) == 2
        assert TEST_KEY not in json.dumps(report.to_dict())


def test_offsite_backup_accounts_for_corrupted_archive_and_continues(tmp_path: Path) -> None:
    good = _archive(tmp_path, "aida-20261225T021700Z.dump")
    bad = _archive(tmp_path, "aida-20261225T021800Z.dump", payload=b"bad-archive" * 50)
    bad.write_bytes(b"corrupted" + bad.read_bytes())
    client = MemoryObjectClient()

    report = run_offsite_backup(_settings(tmp_path), client=client)

    assert report.ok is False
    assert report.scanned == 2
    assert report.verified == 1
    assert report.failed == 1
    statuses = {item.archive: item.status for item in report.results}
    assert statuses[good.name] == "verified"
    assert statuses[bad.name] == "failed"
    assert report.results[1].error is not None


def test_offsite_backup_requires_archives(tmp_path: Path) -> None:
    (tmp_path / "backups").mkdir()
    with pytest.raises(OffsiteBackupError, match="No verified backup archives"):
        run_offsite_backup(_settings(tmp_path), client=MemoryObjectClient())


def test_offsite_cli_exit_codes_and_safe_output(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    archive = _archive(tmp_path)
    monkeypatch.setenv("AIDA_OFFSITE_S3_BUCKET", "aida-offsite")
    monkeypatch.setenv("OFFSITE_BACKUP_ENCRYPTION_KEY", TEST_KEY)
    client = MemoryObjectClient()
    monkeypatch.setattr(
        "security_py.service.__main__.run_offsite_backup",
        lambda settings: run_offsite_backup(settings, client=client),
    )
    monkeypatch.setattr(
        "security_py.service.offsite.S3OffsiteClient",
        lambda **_: client,
    )
    monkeypatch.setattr(
        "sys.argv",
        [
            "security-admin",
            "offsite-backup",
            "--archive-dir",
            str(tmp_path / "backups"),
            "--scratch-dir",
            str(tmp_path / "scratch"),
        ],
    )
    admin_cli.main()
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert payload["ok"] is True
    assert payload["verified"] == 1
    assert TEST_KEY not in captured.out
    assert TEST_KEY not in captured.err
    assert archive.name in captured.out

    client.fail_put_file = True
    with pytest.raises(SystemExit) as excinfo:
        admin_cli.main()
    assert excinfo.value.code == 1
    captured = capsys.readouterr()
    assert json.loads(captured.out)["ok"] is False
    assert TEST_KEY not in captured.out
    assert TEST_KEY not in captured.err
