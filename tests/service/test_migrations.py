"""Alembic migration tests."""

from __future__ import annotations

import sqlite3

from alembic import command

from security_py.service.bootstrap import alembic_config, run_migrations
from security_py.service.config import ServiceSettings


def _settings(tmp_path) -> tuple[ServiceSettings, str]:
    database = tmp_path / "migrations.db"
    settings = ServiceSettings(
        database_url=f"sqlite+aiosqlite:///{database.as_posix()}",
        jwt_secret="x" * 32,
    )
    return settings, str(database)


def test_migrations_create_schema_and_match_models(tmp_path) -> None:
    settings, database = _settings(tmp_path)

    run_migrations(settings)
    run_migrations(settings)  # idempotent

    with sqlite3.connect(database) as connection:
        tables = {
            row[0]
            for row in connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'")
        }

    assert {
        "alembic_version",
        "tenants",
        "memberships",
        "repositories",
        "scan_jobs",
        "findings",
        "overrides",
        "evidence",
        "artifacts",
        "policy_reports",
        "retention_runs",
        "revoked_tokens",
        "audit_events",
    } <= tables

    # Fails when the models and migration history drift apart.
    command.check(alembic_config(settings))
