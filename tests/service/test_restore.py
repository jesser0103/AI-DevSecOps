"""Restore-drill safety, verification, RPO/RTO, and CLI tests."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine

from security_py.service import __main__ as admin_cli
from security_py.service import restore
from security_py.service.models import (
    Artifact,
    Base,
    Evidence,
    Finding,
    Repository,
    ScanJob,
    Tenant,
)

SECRET_PASSWORD = "restore-drill-super-secret-value"


def _valid_settings(tmp_path: Path, **overrides: Any) -> restore.RestoreDrillSettings:
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    archive = tmp_path / f"aida-{stamp}.dump"
    archive.write_bytes(b"PGDMP-restore-drill-payload")
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    (tmp_path / f"{archive.name}.sha256").write_text(
        f"{digest}  {archive.name}\n", encoding="ascii"
    )
    values: dict[str, Any] = {
        "archive": archive,
        "scratch_database_url": (
            f"postgresql://tester:{SECRET_PASSWORD}@scratch.example:5432/aida_restore_drill_unit"
        ),
        "live_database_url": (f"postgresql://tester:{SECRET_PASSWORD}@live.example:5432/aida"),
    }
    values.update(overrides)
    return restore.RestoreDrillSettings(**values)


async def _sqlite_session(tmp_path: Path) -> tuple[Any, AsyncSession]:
    engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'restore.db').as_posix()}")
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
        await connection.execute(
            text("CREATE TABLE alembic_version (version_num VARCHAR(64) PRIMARY KEY)")
        )
    session = AsyncSession(engine, expire_on_commit=False)
    return engine, session


async def _seed_rows(session: AsyncSession, *, insert_revision: bool = True) -> None:
    tenant = Tenant(slug="restore-tenant", name="Restore Tenant")
    session.add(tenant)
    await session.flush()
    repository = Repository(tenant_id=tenant.id, slug="app")
    session.add(repository)
    await session.flush()
    scan_job = ScanJob(
        tenant_id=tenant.id,
        repository_id=repository.id,
        commit_sha="a" * 40,
        idempotency_key="restore-drill",
    )
    session.add(scan_job)
    await session.flush()
    session.add(
        Finding(
            tenant_id=tenant.id,
            repository_id=repository.id,
            scan_job_id=scan_job.id,
            rule_id="SEC001",
            severity="high",
            category="security",
            title="Example finding",
            message="bounded message",
            file_path="app.py",
            line=1,
            fingerprint="f" * 64,
        )
    )
    session.add(
        Evidence(
            tenant_id=tenant.id,
            repository_id=repository.id,
            scan_job_id=scan_job.id,
            commit_sha="a" * 40,
            decision="approve",
            receipt_digest="r" * 64,
            payload={"bounded": True},
        )
    )
    session.add(
        Artifact(
            tenant_id=tenant.id,
            repository_id=repository.id,
            scan_job_id=scan_job.id,
            commit_sha="a" * 40,
            kind="sarif",
            media_type="application/sarif+json",
            digest="d" * 64,
            size_bytes=123,
            storage_backend="filesystem",
            storage_key="tenants/restore/sarif.json",
        )
    )
    if insert_revision:
        await session.execute(
            text("INSERT INTO alembic_version (version_num) VALUES (:revision)"),
            {"revision": "rev_head"},
        )
    await session.commit()


def test_expected_alembic_revision_matches_packaged_head() -> None:
    assert restore.expected_alembic_revision() == "4f7a2c9d1e03"


def test_settings_validate_scratch_url_and_live_database_guard(tmp_path: Path) -> None:
    settings = _valid_settings(tmp_path)
    settings.validate()

    system_db = settings.scratch_database_url.replace("aida_restore_drill_unit", "postgres")
    with pytest.raises(restore.RestoreDrillError, match="system database"):
        _valid_settings(tmp_path, scratch_database_url=system_db).validate()

    unprefixed = settings.scratch_database_url.replace("aida_restore_drill_unit", "aida")
    with pytest.raises(restore.RestoreDrillError, match="must start with"):
        _valid_settings(tmp_path, scratch_database_url=unprefixed).validate()

    with pytest.raises(restore.RestoreDrillError, match="live database name"):
        _valid_settings(
            tmp_path,
            live_database_url=(
                f"postgresql://tester:{SECRET_PASSWORD}@live.example:5432/aida_restore_drill_unit"
            ),
        ).validate()

    with pytest.raises(restore.RestoreDrillError, match="live database server"):
        _valid_settings(
            tmp_path,
            scratch_database_url=(
                f"postgresql://tester:{SECRET_PASSWORD}@live.example:5432/aida_restore_drill_other"
            ),
        ).validate()

    _valid_settings(
        tmp_path,
        scratch_database_url=(
            f"postgresql://tester:{SECRET_PASSWORD}@live.example:5433/aida_restore_drill_other"
        ),
    ).validate()

    with pytest.raises(restore.RestoreDrillError, match="PostgreSQL"):
        _valid_settings(tmp_path, scratch_database_url="sqlite+aiosqlite:///restore.db").validate()

    with pytest.raises(restore.RestoreDrillError, match="valid PostgreSQL URL"):
        _valid_settings(tmp_path, scratch_database_url="not a url").validate()

    for target_field in ("rpo_target_seconds", "rto_target_seconds"):
        with pytest.raises(restore.RestoreDrillError, match="target must be between"):
            _valid_settings(tmp_path, **{target_field: 0}).validate()
        with pytest.raises(restore.RestoreDrillError, match="target must be between"):
            _valid_settings(tmp_path, **{target_field: 10**9}).validate()
    with pytest.raises(restore.RestoreDrillError, match="pg_restore command"):
        _valid_settings(tmp_path, pg_restore=" ").validate()

    for value in (
        settings.scratch_database_url.replace("aida_restore_drill_unit", "live"),
        "postgresql://user:secretpw@db.example:5432/aida_live",
        "bad",
    ):
        with pytest.raises(restore.RestoreDrillError) as excinfo:
            _valid_settings(
                tmp_path,
                scratch_database_url=value,
                live_database_url="postgresql://user:othersecret@live.example:5432/aida",
            ).validate()
        assert SECRET_PASSWORD not in str(excinfo.value)
        assert "othersecret" not in str(excinfo.value)


def test_from_env_requires_explicit_scratch_url(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    archive = tmp_path / "aida-20261225T021700Z.dump"
    monkeypatch.setenv(
        "SECURITY_SERVICE_DATABASE_URL",
        f"postgresql://tester:{SECRET_PASSWORD}@live.example:5432/aida",
    )
    monkeypatch.delenv("AIDA_RESTORE_SCRATCH_DATABASE_URL", raising=False)
    with pytest.raises(restore.RestoreDrillError, match="AIDA_RESTORE_SCRATCH_DATABASE_URL"):
        restore.RestoreDrillSettings.from_env(archive=archive)

    monkeypatch.setenv(
        "AIDA_RESTORE_SCRATCH_DATABASE_URL",
        f"postgresql://tester:{SECRET_PASSWORD}@scratch.example:5432/aida_restore_drill_ci",
    )
    settings = restore.RestoreDrillSettings.from_env(
        archive=archive,
        rpo_target_seconds=3600,
        rto_target_seconds=900,
    )
    assert settings.archive == archive
    assert settings.rpo_target_seconds == 3600
    assert settings.rto_target_seconds == 900


def test_backup_created_at_uses_filename_timestamp_or_mtime(tmp_path: Path) -> None:
    named = tmp_path / "aida-20261225T021700Z.dump"
    named.write_bytes(b"dump")
    created, source = restore.backup_created_at(named)
    assert created == datetime(2026, 12, 25, 2, 17, tzinfo=UTC)
    assert source == "filename"

    other = tmp_path / "aida-manual.dump"
    other.write_bytes(b"dump")
    timestamp = datetime(2026, 12, 20, 12, 0, tzinfo=UTC).timestamp()
    os.utime(other, (timestamp, timestamp))
    created, source = restore.backup_created_at(other)
    assert created == datetime(2026, 12, 20, 12, 0, tzinfo=UTC)
    assert source == "mtime"

    with pytest.raises(restore.RestoreDrillError, match="missing or unreadable"):
        restore.backup_created_at(tmp_path / "aida-missing.dump")


async def test_verify_rows_accepts_restored_revision_and_representative_rows(
    tmp_path: Path,
) -> None:
    engine, session = await _sqlite_session(tmp_path)
    try:
        await _seed_rows(session)
        verification = await restore._verify_rows(
            session,
            expected_revision="rev_head",
            allow_empty_data=False,
        )
        assert verification.alembic_revision == "rev_head"
        assert verification.row_counts == {
            "tenants": 1,
            "scan_jobs": 1,
            "findings": 1,
            "evidence": 1,
            "artifacts": 1,
        }
        assert verification.representative_rows_verified == (
            "tenant",
            "scan_job",
            "findings",
            "evidence",
        )
    finally:
        await session.close()
        await engine.dispose()


async def test_verify_rows_rejects_revision_missing_data_and_orphans(
    tmp_path: Path,
) -> None:
    engine, session = await _sqlite_session(tmp_path)
    try:
        with pytest.raises(restore.RestoreDrillError, match="exactly one Alembic revision"):
            await restore._verify_rows(
                session,
                expected_revision="rev_head",
                allow_empty_data=True,
            )

        await session.execute(
            text("INSERT INTO alembic_version (version_num) VALUES (:revision)"),
            {"revision": "wrong"},
        )
        await session.commit()
        with pytest.raises(restore.RestoreDrillError, match="does not match"):
            await restore._verify_rows(
                session,
                expected_revision="rev_head",
                allow_empty_data=True,
            )

        await session.execute(text("DELETE FROM alembic_version"))
        await session.execute(
            text("INSERT INTO alembic_version (version_num) VALUES (:revision)"),
            {"revision": "rev_head"},
        )
        await session.commit()
        with pytest.raises(restore.RestoreDrillError, match="missing representative rows"):
            await restore._verify_rows(
                session,
                expected_revision="rev_head",
                allow_empty_data=False,
            )
        empty = await restore._verify_rows(
            session,
            expected_revision="rev_head",
            allow_empty_data=True,
        )
        assert empty.row_counts["tenants"] == 0
        assert empty.representative_rows_verified == ()

        await _seed_rows(session, insert_revision=False)
        orphan = Finding(
            tenant_id=uuid.uuid4(),
            repository_id=uuid.uuid4(),
            scan_job_id=uuid.uuid4(),
            rule_id="SEC999",
            severity="low",
            category="security",
            title="Orphan",
            message="orphan",
            file_path="orphan.py",
            line=1,
            fingerprint="e" * 64,
        )
        session.add(orphan)
        await session.commit()
        with pytest.raises(restore.RestoreDrillError, match="orphaned finding rows"):
            await restore._verify_rows(
                session,
                expected_revision="rev_head",
                allow_empty_data=False,
            )
    finally:
        await session.close()
        await engine.dispose()


async def test_verify_rows_requires_alembic_version_table(tmp_path: Path) -> None:
    engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'no-alembic.db').as_posix()}")
    try:
        async with engine.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)
        async with AsyncSession(engine, expire_on_commit=False) as session:
            with pytest.raises(restore.RestoreDrillError, match="Alembic revision"):
                await restore._verify_rows(
                    session,
                    expected_revision="rev_head",
                    allow_empty_data=True,
                )
    finally:
        await engine.dispose()


async def test_run_restore_drill_orchestrates_verifies_and_cleans_up(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    settings = _valid_settings(tmp_path)
    calls: list[tuple[str, Any]] = []

    async def fake_create(scratch: Any) -> None:
        calls.append(("create", scratch.database))

    async def fake_restore(pg_restore: str, archive: Path, scratch: Any) -> float:
        calls.append(("restore", (pg_restore, archive.name, scratch.database)))
        return 1.25

    async def fake_verify(
        url: str,
        *,
        expected_revision: str,
        allow_empty_data: bool,
    ) -> restore.RestoredDatabaseVerification:
        calls.append(("verify", (expected_revision, allow_empty_data)))
        assert SECRET_PASSWORD in url
        return restore.RestoredDatabaseVerification(
            alembic_revision=expected_revision,
            row_counts={"tenants": 1, "scan_jobs": 1, "findings": 1, "evidence": 1},
            representative_rows_verified=("tenant", "scan_job", "findings", "evidence"),
        )

    async def fake_drop(scratch: Any) -> bool:
        calls.append(("drop", scratch.database))
        return True

    monkeypatch.setattr(restore, "_create_scratch_database", fake_create)
    monkeypatch.setattr(restore, "_run_pg_restore", fake_restore)
    monkeypatch.setattr(restore, "_verify_restored_rows", fake_verify)
    monkeypatch.setattr(restore, "_drop_scratch_database", fake_drop)

    report = await restore.run_restore_drill(settings, expected_revision="rev_head")

    assert report.ok is True
    assert report.archive == settings.archive.name
    assert report.rto_seconds == 1.25
    assert report.rto_within_target is True
    assert report.rpo_target_seconds == restore.DEFAULT_RPO_TARGET_SECONDS
    assert report.restored_alembic_revision == "rev_head"
    assert report.scratch_database == "aida_restore_drill_unit"
    assert report.scratch_cleaned_up is True
    assert calls == [
        ("create", "aida_restore_drill_unit"),
        ("restore", ("pg_restore", settings.archive.name, "aida_restore_drill_unit")),
        ("verify", ("rev_head", False)),
        ("drop", "aida_restore_drill_unit"),
    ]
    payload = json.dumps(report.to_dict(), sort_keys=True)
    assert SECRET_PASSWORD not in payload
    assert "postgresql://" not in payload
    assert report.to_dict()["rpo_seconds"] >= 0


async def test_run_restore_drill_rejects_corrupt_archive_before_scratch(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    settings = _valid_settings(tmp_path)
    settings.archive.write_bytes(settings.archive.read_bytes() + b"tamper")
    touched = False

    async def fake_create(scratch: Any) -> None:
        nonlocal touched
        touched = True

    monkeypatch.setattr(restore, "_create_scratch_database", fake_create)
    with pytest.raises(restore.RestoreDrillError, match="failed verification"):
        await restore.run_restore_drill(settings)
    assert touched is False


async def test_run_restore_drill_drops_scratch_on_restore_and_verify_failure(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    settings = _valid_settings(tmp_path)
    dropped: list[str] = []

    async def fake_create(scratch: Any) -> None:
        return None

    async def fake_drop(scratch: Any) -> bool:
        dropped.append(scratch.database or "")
        return True

    async def failing_restore(pg_restore: str, archive: Path, scratch: Any) -> float:
        raise restore.RestoreDrillError("pg_restore failed with exit code 1")

    monkeypatch.setattr(restore, "_create_scratch_database", fake_create)
    monkeypatch.setattr(restore, "_drop_scratch_database", fake_drop)
    monkeypatch.setattr(restore, "_run_pg_restore", failing_restore)
    with pytest.raises(restore.RestoreDrillError, match="pg_restore failed"):
        await restore.run_restore_drill(settings, expected_revision="rev_head")
    assert dropped == ["aida_restore_drill_unit"]

    dropped.clear()

    async def ok_restore(pg_restore: str, archive: Path, scratch: Any) -> float:
        return 0.2

    async def failing_verify(
        url: str,
        *,
        expected_revision: str,
        allow_empty_data: bool,
    ) -> restore.RestoredDatabaseVerification:
        raise restore.RestoreDrillError("missing representative rows")

    monkeypatch.setattr(restore, "_run_pg_restore", ok_restore)
    monkeypatch.setattr(restore, "_verify_restored_rows", failing_verify)
    with pytest.raises(restore.RestoreDrillError, match="missing representative"):
        await restore.run_restore_drill(settings, expected_revision="rev_head")
    assert dropped == ["aida_restore_drill_unit"]


async def test_run_restore_drill_fails_when_rpo_or_rto_target_is_exceeded(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    old_archive = tmp_path / "aida-20200101T000000Z.dump"
    old_archive.write_bytes(b"PGDMP-old")
    digest = hashlib.sha256(old_archive.read_bytes()).hexdigest()
    (tmp_path / f"{old_archive.name}.sha256").write_text(
        f"{digest}  {old_archive.name}\n", encoding="ascii"
    )
    rpo_settings = _valid_settings(
        tmp_path,
        archive=old_archive,
        rpo_target_seconds=60,
        rto_target_seconds=60,
    )
    dropped: list[str] = []

    async def fake_create(scratch: Any) -> None:
        return None

    async def fake_drop(scratch: Any) -> bool:
        dropped.append(scratch.database or "")
        return True

    async def fake_restore(pg_restore: str, archive: Path, scratch: Any) -> float:
        return 0.1

    async def fake_verify(
        url: str,
        *,
        expected_revision: str,
        allow_empty_data: bool,
    ) -> restore.RestoredDatabaseVerification:
        return restore.RestoredDatabaseVerification(
            alembic_revision=expected_revision,
            row_counts={"tenants": 1, "scan_jobs": 0, "findings": 0, "evidence": 0},
            representative_rows_verified=("tenant",),
        )

    monkeypatch.setattr(restore, "_create_scratch_database", fake_create)
    monkeypatch.setattr(restore, "_drop_scratch_database", fake_drop)
    monkeypatch.setattr(restore, "_run_pg_restore", fake_restore)
    monkeypatch.setattr(restore, "_verify_restored_rows", fake_verify)
    with pytest.raises(restore.RestoreDrillError, match="RPO target"):
        await restore.run_restore_drill(rpo_settings, expected_revision="rev_head")
    assert dropped == ["aida_restore_drill_unit"]

    dropped.clear()
    rto_settings = _valid_settings(
        tmp_path,
        rpo_target_seconds=restore.MAX_TARGET_SECONDS,
        rto_target_seconds=1,
    )

    async def slow_restore(pg_restore: str, archive: Path, scratch: Any) -> float:
        return 5.0

    monkeypatch.setattr(restore, "_run_pg_restore", slow_restore)
    with pytest.raises(restore.RestoreDrillError, match="RTO target"):
        await restore.run_restore_drill(rto_settings, expected_revision="rev_head")
    assert dropped == ["aida_restore_drill_unit"]


async def test_pg_restore_passes_password_only_in_environment_and_sanitizes_errors(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    settings = _valid_settings(tmp_path)
    scratch = restore._scratch_url(settings.scratch_database_url, live_url=None)
    captured: dict[str, Any] = {}

    class FakeProcess:
        returncode = 1

        async def communicate(self) -> tuple[bytes, bytes]:
            return (
                b"",
                (
                    f"pg_restore: error: connection to {settings.scratch_database_url} "
                    f"password={SECRET_PASSWORD} failed"
                ).encode(),
            )

    async def fake_exec(*args: Any, **kwargs: Any) -> FakeProcess:
        captured["args"] = args
        captured["env"] = kwargs["env"]
        return FakeProcess()

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)

    with pytest.raises(restore.RestoreDrillError) as excinfo:
        await restore._run_pg_restore("pg_restore", settings.archive, scratch)

    args = captured["args"]
    env = captured["env"]
    assert args[0] == "pg_restore"
    assert all(SECRET_PASSWORD not in str(argument) for argument in args)
    assert all("postgresql://" not in str(argument) for argument in args)
    assert args[args.index("--dbname") + 1] == "aida_restore_drill_unit"
    assert env["PGPASSWORD"] == SECRET_PASSWORD
    assert env["PGDATABASE"] == "aida_restore_drill_unit"
    assert env["PGHOST"] == "scratch.example"
    message = str(excinfo.value)
    assert "exit code 1" in message
    assert SECRET_PASSWORD not in message
    assert "postgresql://" not in message
    assert "[redacted]" in message


def _report() -> restore.RestoreDrillReport:
    return restore.RestoreDrillReport(
        archive="aida-20261225T021700Z.dump",
        archive_sha256="a" * 64,
        backup_created_at="2026-12-25T02:17:00Z",
        backup_created_at_source="filename",
        rpo_seconds=1.0,
        rpo_target_seconds=86400,
        rpo_within_target=True,
        rto_seconds=2.0,
        rto_target_seconds=3600,
        rto_within_target=True,
        total_duration_seconds=2.1,
        expected_alembic_revision="rev_head",
        restored_alembic_revision="rev_head",
        row_counts={"tenants": 1, "scan_jobs": 1, "findings": 1, "evidence": 1},
        representative_rows_verified=("tenant", "scan_job", "findings", "evidence"),
        scratch_database="aida_restore_drill_unit",
        scratch_cleaned_up=True,
    )


def test_restore_drill_cli_prints_json_and_fails_safely(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    settings = _valid_settings(tmp_path)
    monkeypatch.setenv(
        "AIDA_RESTORE_SCRATCH_DATABASE_URL",
        settings.scratch_database_url,
    )
    monkeypatch.delenv("SECURITY_SERVICE_DATABASE_URL", raising=False)
    monkeypatch.setattr(
        "sys.argv",
        ["security-admin", "restore-drill", "--archive", str(settings.archive)],
    )

    async def fake_run(settings: restore.RestoreDrillSettings) -> restore.RestoreDrillReport:
        assert settings.archive == settings.archive
        return _report()

    monkeypatch.setattr("security_py.service.__main__.run_restore_drill", fake_run)
    admin_cli.main()
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert payload["ok"] is True
    assert payload["restored_alembic_revision"] == "rev_head"
    assert SECRET_PASSWORD not in captured.out
    assert SECRET_PASSWORD not in captured.err

    async def failing_run(
        settings: restore.RestoreDrillSettings,
    ) -> restore.RestoreDrillReport:
        raise restore.RestoreDrillError("pg_restore failed with exit code 1")

    monkeypatch.setattr("security_py.service.__main__.run_restore_drill", failing_run)
    with pytest.raises(SystemExit) as excinfo:
        admin_cli.main()
    assert excinfo.value.code == 1
    captured = capsys.readouterr()
    assert "pg_restore failed" in captured.err
    assert SECRET_PASSWORD not in captured.err

    monkeypatch.delenv("AIDA_RESTORE_SCRATCH_DATABASE_URL")
    with pytest.raises(SystemExit) as excinfo:
        admin_cli.main()
    assert excinfo.value.code == 1
    captured = capsys.readouterr()
    assert "AIDA_RESTORE_SCRATCH_DATABASE_URL is required" in captured.err
