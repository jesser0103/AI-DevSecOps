"""Verified restore drills into a scratch PostgreSQL database.

The drill never targets the live service database. It reads an explicit scratch
URL from ``AIDA_RESTORE_SCRATCH_DATABASE_URL``, requires a scratch-only database
name, rejects matching the live URL, verifies the selected archive against its
``.sha256`` sidecar, restores into the scratch database with ``pg_restore``, and
checks the Alembic revision plus representative tenant, scan, finding, and
evidence rows. The scratch database is dropped afterwards so repeated drills do
not accumulate data.

Reports contain only bounded metadata: archive basename, digests, timing,
revision, and row counts. Credentials, database URLs, tenant names, source
code, prompts, and artifact contents must never appear in output or logs.
"""

from __future__ import annotations

import asyncio
import os
import re
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from alembic.config import Config
from alembic.script import ScriptDirectory
from sqlalchemy import func, select, text
from sqlalchemy.engine import URL, make_url
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, create_async_engine

from .models import Artifact, Evidence, Finding, Repository, ScanJob, Tenant
from .offsite import OffsiteBackupError, verify_archive_sidecar

SCRATCH_DATABASE_PREFIX = "aida_restore_drill_"
DEFAULT_RPO_TARGET_SECONDS = 24 * 60 * 60
DEFAULT_RTO_TARGET_SECONDS = 60 * 60
MAX_TARGET_SECONDS = 7 * 24 * 60 * 60
_SCRATCH_DATABASE = re.compile(r"^aida_restore_drill_[a-z0-9_]{1,42}$")
_BACKUP_TIMESTAMP = re.compile(r"^aida-(\d{8}T\d{6}Z)\.dump$")
_PG_QUERY_ENV = {
    "sslmode": "PGSSLMODE",
    "sslrootcert": "PGSSLROOTCERT",
    "sslcert": "PGSSLCERT",
    "sslkey": "PGSSLKEY",
    "connect_timeout": "PGCONNECT_TIMEOUT",
    "application_name": "PGAPPNAME",
}
_SAFE_ENV_KEYS = ("PATH", "HOME", "LANG", "LC_ALL", "TMPDIR")
_SAFE_STDERR_LIMIT = 300
_SENSITIVE_TEXT = re.compile(
    r"(postgres(?:ql)?(?:\+asyncpg)?://[^\s'\"]+|password\s*=\s*\S+|PGPASSWORD\s*=\s*\S+)",
    re.IGNORECASE,
)


class RestoreDrillError(RuntimeError):
    """Raised when a restore drill cannot run or fails verification."""


@dataclass(frozen=True)
class RestoreDrillSettings:
    """Operator-supplied settings for one restore drill."""

    archive: Path
    scratch_database_url: str
    live_database_url: str | None = None
    rpo_target_seconds: int = DEFAULT_RPO_TARGET_SECONDS
    rto_target_seconds: int = DEFAULT_RTO_TARGET_SECONDS
    pg_restore: str = "pg_restore"
    allow_empty_data: bool = False

    @classmethod
    def from_env(
        cls,
        *,
        archive: Path,
        rpo_target_seconds: int = DEFAULT_RPO_TARGET_SECONDS,
        rto_target_seconds: int = DEFAULT_RTO_TARGET_SECONDS,
        allow_empty_data: bool = False,
    ) -> RestoreDrillSettings:
        """Read the scratch target only from its dedicated environment variable."""
        scratch_url = os.environ.get("AIDA_RESTORE_SCRATCH_DATABASE_URL", "").strip()
        if not scratch_url:
            raise RestoreDrillError("AIDA_RESTORE_SCRATCH_DATABASE_URL is required")
        live_url = os.environ.get("SECURITY_SERVICE_DATABASE_URL", "").strip() or None
        settings = cls(
            archive=archive,
            scratch_database_url=scratch_url,
            live_database_url=live_url,
            rpo_target_seconds=rpo_target_seconds,
            rto_target_seconds=rto_target_seconds,
            allow_empty_data=allow_empty_data,
        )
        settings.validate()
        return settings

    def validate(self) -> None:
        """Reject unsafe targets and unbounded objective values before work starts."""
        _scratch_url(self.scratch_database_url, live_url=self.live_database_url)
        if not 1 <= self.rpo_target_seconds <= MAX_TARGET_SECONDS:
            raise RestoreDrillError(
                f"RPO target must be between 1 and {MAX_TARGET_SECONDS} seconds"
            )
        if not 1 <= self.rto_target_seconds <= MAX_TARGET_SECONDS:
            raise RestoreDrillError(
                f"RTO target must be between 1 and {MAX_TARGET_SECONDS} seconds"
            )
        if not self.pg_restore.strip():
            raise RestoreDrillError("pg_restore command must not be empty")


@dataclass(frozen=True)
class RestoredDatabaseVerification:
    """Integrity checks performed after the scratch restore completes."""

    alembic_revision: str
    row_counts: dict[str, int]
    representative_rows_verified: tuple[str, ...]


@dataclass(frozen=True)
class RestoreDrillReport:
    """Bounded result of a successful restore drill, including RPO/RTO fields."""

    archive: str
    archive_sha256: str
    backup_created_at: str
    backup_created_at_source: str
    rpo_seconds: float
    rpo_target_seconds: int
    rpo_within_target: bool
    rto_seconds: float
    rto_target_seconds: int
    rto_within_target: bool
    total_duration_seconds: float
    expected_alembic_revision: str
    restored_alembic_revision: str
    row_counts: dict[str, int]
    representative_rows_verified: tuple[str, ...]
    scratch_database: str
    scratch_cleaned_up: bool
    ok: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "archive": self.archive,
            "archive_sha256": self.archive_sha256,
            "backup_created_at": self.backup_created_at,
            "backup_created_at_source": self.backup_created_at_source,
            "rpo_seconds": round(self.rpo_seconds, 3),
            "rpo_target_seconds": self.rpo_target_seconds,
            "rpo_within_target": self.rpo_within_target,
            "rto_seconds": round(self.rto_seconds, 3),
            "rto_target_seconds": self.rto_target_seconds,
            "rto_within_target": self.rto_within_target,
            "total_duration_seconds": round(self.total_duration_seconds, 3),
            "expected_alembic_revision": self.expected_alembic_revision,
            "restored_alembic_revision": self.restored_alembic_revision,
            "row_counts": dict(self.row_counts),
            "representative_rows_verified": list(self.representative_rows_verified),
            "scratch_database": self.scratch_database,
            "scratch_cleaned_up": self.scratch_cleaned_up,
        }


def _normalize_postgres_url(raw: str) -> str:
    value = raw.strip()
    if value.startswith("postgres://"):
        return "postgresql+asyncpg://" + value[len("postgres://") :]
    if value.startswith("postgresql://"):
        return "postgresql+asyncpg://" + value[len("postgresql://") :]
    return value


def _parse_postgres_url(raw: str, *, label: str) -> URL:
    try:
        url = make_url(_normalize_postgres_url(raw))
    except Exception:  # noqa: BLE001 - never echo the URL or driver details
        raise RestoreDrillError(f"{label} is not a valid PostgreSQL URL") from None
    if url.get_backend_name() != "postgresql":
        raise RestoreDrillError(f"{label} must use PostgreSQL")
    if not url.host or not url.database:
        raise RestoreDrillError(f"{label} must include a host and database name")
    return url


def _scratch_url(raw_scratch: str, *, live_url: str | None) -> URL:
    scratch = _parse_postgres_url(raw_scratch, label="Scratch database URL")
    database = scratch.database or ""
    if database not in {"postgres", "template0", "template1"} and not _SCRATCH_DATABASE.fullmatch(
        database
    ):
        raise RestoreDrillError(
            "Scratch database name must start with "
            f"{SCRATCH_DATABASE_PREFIX!r} and use lowercase letters, digits, and underscores"
        )
    if database in {"postgres", "template0", "template1"}:
        raise RestoreDrillError("Scratch database URL must not target a PostgreSQL system database")
    if live_url:
        live = _parse_postgres_url(live_url, label="Live database URL")
        if database == live.database:
            raise RestoreDrillError("Scratch database must not have the live database name")
        if (scratch.host or "").lower() == (live.host or "").lower() and (scratch.port or 5432) == (
            live.port or 5432
        ):
            raise RestoreDrillError("Scratch database URL must not target the live database server")
    return scratch


def _render_url(url: URL) -> str:
    return url.render_as_string(hide_password=False)


def _alembic_config() -> Config:
    config = Config()
    config.set_main_option(
        "script_location",
        str(Path(__file__).resolve().parents[1] / "migrations"),
    )
    return config


def expected_alembic_revision() -> str:
    """Return the single packaged Alembic head revision."""
    try:
        heads = ScriptDirectory.from_config(_alembic_config()).get_heads()
    except Exception as exc:  # noqa: BLE001 - sanitize migration script failures
        raise RestoreDrillError(
            f"Unable to resolve expected Alembic revision: {type(exc).__name__}"
        ) from None
    if len(heads) != 1 or not isinstance(heads[0], str) or not heads[0]:
        raise RestoreDrillError("Expected exactly one Alembic head revision")
    return heads[0]


def backup_created_at(archive: Path) -> tuple[datetime, str]:
    """Determine backup creation time from the archive name or file mtime."""
    match = _BACKUP_TIMESTAMP.fullmatch(archive.name)
    if match is not None:
        try:
            stamp = datetime.strptime(match.group(1), "%Y%m%dT%H%M%SZ").replace(tzinfo=UTC)
        except ValueError:
            stamp = None
        if stamp is not None:
            return stamp, "filename"
    try:
        modified = datetime.fromtimestamp(archive.stat().st_mtime, tz=UTC)
    except OSError:
        raise RestoreDrillError("Selected backup archive is missing or unreadable") from None
    return modified, "mtime"


def _sanitize_stderr(raw: bytes) -> str:
    try:
        text_value = raw.decode("utf-8", errors="replace")
    except Exception:  # noqa: BLE001
        return ""
    cleaned = _SENSITIVE_TEXT.sub("[redacted]", text_value)
    cleaned = " ".join(cleaned.split())
    return cleaned[-_SAFE_STDERR_LIMIT:]


def _pg_environment(scratch: URL) -> dict[str, str]:
    env = {key: os.environ[key] for key in _SAFE_ENV_KEYS if key in os.environ}
    env.setdefault("PATH", "/usr/local/bin:/usr/bin:/bin")
    if scratch.host:
        env["PGHOST"] = scratch.host
    env["PGPORT"] = str(scratch.port or 5432)
    if scratch.database:
        env["PGDATABASE"] = scratch.database
    if scratch.username is not None:
        env["PGUSER"] = unquote(scratch.username)
    if scratch.password is not None:
        env["PGPASSWORD"] = unquote(scratch.password)
    for key, value in scratch.query.items():
        if key == "ssl":
            lowered = str(value).lower()
            if lowered in {"true", "1"}:
                env["PGSSLMODE"] = "require"
            elif lowered in {"false", "0"}:
                env["PGSSLMODE"] = "disable"
            else:
                env["PGSSLMODE"] = str(value)
            continue
        target = _PG_QUERY_ENV.get(key)
        if target is not None and not isinstance(value, tuple):
            env[target] = str(value)
    return env


async def _create_scratch_database(scratch: URL) -> None:
    admin = scratch.set(database="postgres")
    engine: AsyncEngine | None = None
    try:
        engine = create_async_engine(_render_url(admin), isolation_level="AUTOCOMMIT")
        database = scratch.database or ""
        if not _SCRATCH_DATABASE.fullmatch(database):
            raise RestoreDrillError("Refusing to manage an unvalidated scratch database name")
        quoted = f'"{database}"'
        async with engine.connect() as connection:
            await connection.execute(text(f"DROP DATABASE IF EXISTS {quoted} WITH (FORCE)"))
            await connection.execute(text(f"CREATE DATABASE {quoted}"))
    except RestoreDrillError:
        raise
    except Exception as exc:  # noqa: BLE001 - sanitize connection errors
        raise RestoreDrillError(
            f"Failed to create scratch PostgreSQL database: {type(exc).__name__}"
        ) from None
    finally:
        if engine is not None:
            await engine.dispose()


async def _drop_scratch_database(scratch: URL) -> bool:
    admin = scratch.set(database="postgres")
    engine: AsyncEngine | None = None
    try:
        engine = create_async_engine(_render_url(admin), isolation_level="AUTOCOMMIT")
        database = scratch.database or ""
        if not _SCRATCH_DATABASE.fullmatch(database):
            return False
        async with engine.connect() as connection:
            await connection.execute(text(f'DROP DATABASE IF EXISTS "{database}" WITH (FORCE)'))
        return True
    except Exception:  # noqa: BLE001 - cleanup is best effort; never echo credentials
        return False
    finally:
        if engine is not None:
            await engine.dispose()


async def _run_pg_restore(pg_restore: str, archive: Path, scratch: URL) -> float:
    env = _pg_environment(scratch)
    started = time.perf_counter()
    try:
        process = await asyncio.create_subprocess_exec(
            pg_restore,
            "--exit-on-error",
            "--no-owner",
            "--no-privileges",
            "--clean",
            "--if-exists",
            "--dbname",
            scratch.database or "",
            str(archive),
            env=env,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.PIPE,
        )
    except FileNotFoundError:
        raise RestoreDrillError("pg_restore is not installed in this image") from None
    except OSError as exc:
        raise RestoreDrillError(f"Unable to start pg_restore: {type(exc).__name__}") from None
    _, stderr = await process.communicate()
    duration = time.perf_counter() - started
    if process.returncode != 0:
        detail = _sanitize_stderr(stderr)
        suffix = f": {detail}" if detail else ""
        raise RestoreDrillError(f"pg_restore failed with exit code {process.returncode}{suffix}")
    return duration


def _count(session: AsyncSession, model: Any) -> Any:
    return session.scalar(select(func.count()).select_from(model))


async def _verify_rows(
    session: AsyncSession,
    *,
    expected_revision: str,
    allow_empty_data: bool,
) -> RestoredDatabaseVerification:
    try:
        revisions = list(await session.scalars(text("SELECT version_num FROM alembic_version")))
    except SQLAlchemyError as exc:
        raise RestoreDrillError(
            f"Restored database is missing a readable Alembic revision: {type(exc).__name__}"
        ) from None
    if len(revisions) != 1 or not isinstance(revisions[0], str):
        raise RestoreDrillError("Restored database must contain exactly one Alembic revision")
    restored_revision = revisions[0]
    if restored_revision != expected_revision:
        raise RestoreDrillError(
            "Restored database Alembic revision does not match the expected head"
        )

    try:
        tenant_count = int(await _count(session, Tenant) or 0)
        scan_job_count = int(await _count(session, ScanJob) or 0)
        finding_count = int(await _count(session, Finding) or 0)
        evidence_count = int(await _count(session, Evidence) or 0)
        artifact_count = int(await _count(session, Artifact) or 0)
    except SQLAlchemyError as exc:
        raise RestoreDrillError(
            f"Restored database is missing required tables: {type(exc).__name__}"
        ) from None

    counts = {
        "tenants": tenant_count,
        "scan_jobs": scan_job_count,
        "findings": finding_count,
        "evidence": evidence_count,
        "artifacts": artifact_count,
    }
    required = {
        "tenants": tenant_count,
        "scan_jobs": scan_job_count,
        "findings": finding_count,
        "evidence": evidence_count,
    }
    if not allow_empty_data:
        missing = [name for name, count in required.items() if count < 1]
        if missing:
            raise RestoreDrillError(
                "Restored database is missing representative rows for: " + ", ".join(missing)
            )

    verified: list[str] = []
    if tenant_count:
        sample_tenant = await session.scalar(select(Tenant.id).limit(1))
        if sample_tenant is None:
            raise RestoreDrillError("Restored tenant row could not be read")
        verified.append("tenant")
    if scan_job_count:
        try:
            joined_jobs = int(
                await session.scalar(
                    select(func.count())
                    .select_from(ScanJob)
                    .join(Tenant, ScanJob.tenant_id == Tenant.id)
                    .join(Repository, ScanJob.repository_id == Repository.id)
                )
                or 0
            )
            sample_job = await session.scalar(select(ScanJob.id).limit(1))
        except SQLAlchemyError as exc:
            raise RestoreDrillError(
                f"Restored scan job verification failed: {type(exc).__name__}"
            ) from None
        if sample_job is None or joined_jobs != scan_job_count:
            raise RestoreDrillError("Restored database has orphaned scan job rows")
        verified.append("scan_job")
    if finding_count:
        try:
            joined_findings = int(
                await session.scalar(
                    select(func.count())
                    .select_from(Finding)
                    .join(
                        ScanJob,
                        (Finding.scan_job_id == ScanJob.id)
                        & (Finding.tenant_id == ScanJob.tenant_id),
                    )
                )
                or 0
            )
            sample_finding = await session.scalar(select(Finding.id).limit(1))
        except SQLAlchemyError as exc:
            raise RestoreDrillError(
                f"Restored finding verification failed: {type(exc).__name__}"
            ) from None
        if sample_finding is None or joined_findings != finding_count:
            raise RestoreDrillError("Restored database has orphaned finding rows")
        verified.append("findings")
    if evidence_count:
        try:
            joined_evidence = int(
                await session.scalar(
                    select(func.count())
                    .select_from(Evidence)
                    .join(
                        ScanJob,
                        (Evidence.scan_job_id == ScanJob.id)
                        & (Evidence.tenant_id == ScanJob.tenant_id),
                    )
                )
                or 0
            )
            sample_evidence = await session.scalar(select(Evidence.id).limit(1))
        except SQLAlchemyError as exc:
            raise RestoreDrillError(
                f"Restored evidence verification failed: {type(exc).__name__}"
            ) from None
        if sample_evidence is None or joined_evidence != evidence_count:
            raise RestoreDrillError("Restored database has orphaned evidence rows")
        verified.append("evidence")

    return RestoredDatabaseVerification(
        alembic_revision=restored_revision,
        row_counts=counts,
        representative_rows_verified=tuple(verified),
    )


async def _verify_restored_rows(
    scratch_url: str,
    *,
    expected_revision: str,
    allow_empty_data: bool,
) -> RestoredDatabaseVerification:
    engine: AsyncEngine | None = None
    try:
        engine = create_async_engine(scratch_url)
        async with AsyncSession(engine, expire_on_commit=False) as session:
            return await _verify_rows(
                session,
                expected_revision=expected_revision,
                allow_empty_data=allow_empty_data,
            )
    except RestoreDrillError:
        raise
    except Exception as exc:  # noqa: BLE001 - sanitize connection details
        raise RestoreDrillError(
            f"Restored database verification failed: {type(exc).__name__}"
        ) from None
    finally:
        if engine is not None:
            await engine.dispose()


async def run_restore_drill(
    settings: RestoreDrillSettings,
    *,
    expected_revision: str | None = None,
) -> RestoreDrillReport:
    """Restore one verified archive into an empty scratch database and verify it."""
    settings.validate()
    started_wall = datetime.now(UTC)
    started_clock = time.perf_counter()
    try:
        archive_sha = verify_archive_sidecar(settings.archive)
    except OffsiteBackupError as exc:
        raise RestoreDrillError(f"Selected backup archive failed verification: {exc}") from None
    created_at, created_source = backup_created_at(settings.archive)
    rpo_seconds = max(0.0, (started_wall - created_at).total_seconds())
    scratch = _scratch_url(settings.scratch_database_url, live_url=settings.live_database_url)
    expected = expected_revision or expected_alembic_revision()

    await _create_scratch_database(scratch)
    restore_duration = 0.0
    verification: RestoredDatabaseVerification | None = None
    try:
        restore_duration = await _run_pg_restore(settings.pg_restore, settings.archive, scratch)
        verification = await _verify_restored_rows(
            _render_url(scratch),
            expected_revision=expected,
            allow_empty_data=settings.allow_empty_data,
        )
    finally:
        cleaned = await _drop_scratch_database(scratch)

    assert verification is not None
    total_duration = time.perf_counter() - started_clock
    rpo_within = rpo_seconds <= settings.rpo_target_seconds
    rto_within = restore_duration <= settings.rto_target_seconds
    if not rpo_within:
        raise RestoreDrillError(
            "Restore drill backup age exceeded the RPO target: "
            f"{rpo_seconds:.1f}s > {settings.rpo_target_seconds}s"
        )
    if not rto_within:
        raise RestoreDrillError(
            "Restore drill duration exceeded the RTO target: "
            f"{restore_duration:.1f}s > {settings.rto_target_seconds}s"
        )
    return RestoreDrillReport(
        archive=settings.archive.name,
        archive_sha256=archive_sha,
        backup_created_at=created_at.isoformat().replace("+00:00", "Z"),
        backup_created_at_source=created_source,
        rpo_seconds=rpo_seconds,
        rpo_target_seconds=settings.rpo_target_seconds,
        rpo_within_target=rpo_within,
        rto_seconds=restore_duration,
        rto_target_seconds=settings.rto_target_seconds,
        rto_within_target=rto_within,
        total_duration_seconds=total_duration,
        expected_alembic_revision=expected,
        restored_alembic_revision=verification.alembic_revision,
        row_counts=dict(verification.row_counts),
        representative_rows_verified=verification.representative_rows_verified,
        scratch_database=scratch.database or "",
        scratch_cleaned_up=cleaned,
    )


__all__ = [
    "DEFAULT_RPO_TARGET_SECONDS",
    "DEFAULT_RTO_TARGET_SECONDS",
    "SCRATCH_DATABASE_PREFIX",
    "RestoreDrillError",
    "RestoreDrillReport",
    "RestoreDrillSettings",
    "RestoredDatabaseVerification",
    "backup_created_at",
    "expected_alembic_revision",
    "run_restore_drill",
]
