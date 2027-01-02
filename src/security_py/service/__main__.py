"""Service administration CLI.

Examples::

    python -m security_py.service init-db
    python -m security_py.service migrate
    python -m security_py.service create-tenant --slug acme --name Acme --admin-subject alice
    python -m security_py.service add-member --tenant acme --subject bob --role reviewer
    python -m security_py.service issue-token --tenant acme --subject bob --ttl-seconds 3600

The installed ``security-admin`` command is equivalent.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

from .bootstrap import BootstrapError, add_member, create_tenant, init_db, issue_token
from .config import ServiceSettings
from .offsite import OffsiteBackupError, OffsiteSettings, run_offsite_backup
from .rbac import Role
from .restore import RestoreDrillError, RestoreDrillSettings, run_restore_drill
from .retention import RetentionError, prune_artifacts


async def _dispatch(args: argparse.Namespace) -> int:
    if args.command == "offsite-backup":
        offsite_settings = OffsiteSettings.from_env(
            archive_dir=Path(args.archive_dir),
            scratch_dir=Path(args.scratch_dir),
        )
        offsite_report = run_offsite_backup(offsite_settings)
        print(json.dumps(offsite_report.to_dict(), sort_keys=True))
        return 0 if offsite_report.ok else 1

    if args.command == "restore-drill":
        restore_settings = RestoreDrillSettings.from_env(
            archive=Path(args.archive),
            rpo_target_seconds=args.rpo_target_seconds,
            rto_target_seconds=args.rto_target_seconds,
            allow_empty_data=args.allow_empty_data,
        )
        restore_report = await run_restore_drill(restore_settings)
        print(json.dumps(restore_report.to_dict(), sort_keys=True))
        return 0 if restore_report.ok else 1

    settings = ServiceSettings.from_env()
    if args.command in {"init-db", "migrate"}:
        await init_db(settings)
        print("Database schema is ready.")
    elif args.command == "create-tenant":
        await create_tenant(
            settings,
            slug=args.slug,
            name=args.name,
            admin_subject=args.admin_subject,
        )
        print(f"Created tenant {args.slug!r} with administrator {args.admin_subject!r}.")
    elif args.command == "add-member":
        await add_member(
            settings,
            tenant_slug=args.tenant,
            subject=args.subject,
            role_value=args.role,
        )
        print(f"Added {args.subject!r} to {args.tenant!r} as {args.role!r}.")
    elif args.command == "issue-token":
        token = await issue_token(
            settings,
            tenant_slug=args.tenant,
            subject=args.subject,
            ttl_seconds=args.ttl_seconds,
        )
        sys.stdout.write(f"{token}\n")
    elif args.command == "prune-artifacts":
        retention_report = await prune_artifacts(
            settings,
            older_than_days=args.retention_days,
            tenant_slug=args.tenant,
            dry_run=args.dry_run,
            batch_size=args.batch_size,
        )
        if retention_report.locked:
            print("Another retention run holds the lock; skipping this pass.")
            return 0
        verb = "Would delete" if retention_report.dry_run else "Deleted"
        print(
            f"{verb} {retention_report.deleted} artifact(s) "
            f"({retention_report.deleted_bytes} bytes) created before "
            f"{retention_report.cutoff.isoformat()}."
        )
        if retention_report.failed:
            print(
                f"Failed to delete {retention_report.failed} artifact(s); they will be retried.",
                file=sys.stderr,
            )
            return 1
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(description="SentinelChain service administration")
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("init-db", help="Create or upgrade the service schema")
    subparsers.add_parser("migrate", help="Apply pending database migrations")

    tenant_parser = subparsers.add_parser("create-tenant", help="Create a tenant")
    tenant_parser.add_argument("--slug", required=True)
    tenant_parser.add_argument("--name", required=True)
    tenant_parser.add_argument("--admin-subject", required=True)

    member_parser = subparsers.add_parser("add-member", help="Add or update a member")
    member_parser.add_argument("--tenant", required=True)
    member_parser.add_argument("--subject", required=True)
    member_parser.add_argument("--role", required=True, choices=[role.value for role in Role])

    token_parser = subparsers.add_parser(
        "issue-token",
        help="Issue a tenant-scoped automation JWT (requires shared HS256 JWT_SECRET)",
    )
    token_parser.add_argument("--tenant", required=True)
    token_parser.add_argument("--subject", required=True)
    token_parser.add_argument("--ttl-seconds", type=int, default=3600)

    prune_parser = subparsers.add_parser(
        "prune-artifacts",
        help="Delete SARIF/SBOM artifacts older than a retention window",
    )
    prune_parser.add_argument("--retention-days", required=True, type=int)
    prune_parser.add_argument("--tenant", default=None, help="Limit to one tenant slug")
    prune_parser.add_argument("--dry-run", action="store_true")
    prune_parser.add_argument("--batch-size", type=int, default=200)

    offsite_parser = subparsers.add_parser(
        "offsite-backup",
        help="Encrypt, upload, and verify PostgreSQL backup archives offsite",
    )
    offsite_parser.add_argument("--archive-dir", default="/backups")
    offsite_parser.add_argument("--scratch-dir", default="/scratch")

    restore_parser = subparsers.add_parser(
        "restore-drill",
        help="Restore a verified backup archive into a scratch PostgreSQL database and verify it",
    )
    restore_parser.add_argument("--archive", required=True)
    restore_parser.add_argument(
        "--rpo-target-seconds",
        type=int,
        default=24 * 60 * 60,
    )
    restore_parser.add_argument(
        "--rto-target-seconds",
        type=int,
        default=60 * 60,
    )
    restore_parser.add_argument(
        "--allow-empty-data",
        action="store_true",
        help="Allow a structurally valid restore without representative tenant/scan rows",
    )

    args = parser.parse_args()
    try:
        exit_code = asyncio.run(_dispatch(args))
    except (BootstrapError, OffsiteBackupError, RestoreDrillError, RetentionError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
    if exit_code:
        raise SystemExit(exit_code)


if __name__ == "__main__":
    main()
