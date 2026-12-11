"""Service administration CLI.

Examples::

    python -m security_py.service init-db
    python -m security_py.service migrate
    python -m security_py.service create-tenant --slug acme --name Acme --admin-subject alice
    python -m security_py.service add-member --tenant acme --subject bob --role reviewer

The installed ``security-admin`` command is equivalent.
"""

from __future__ import annotations

import argparse
import asyncio
import sys

from .bootstrap import BootstrapError, add_member, create_tenant, init_db
from .config import ServiceSettings
from .rbac import Role
from .retention import RetentionError, prune_artifacts


async def _dispatch(args: argparse.Namespace) -> None:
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
    elif args.command == "prune-artifacts":
        report = await prune_artifacts(
            settings,
            older_than_days=args.retention_days,
            tenant_slug=args.tenant,
            dry_run=args.dry_run,
            batch_size=args.batch_size,
        )
        verb = "Would delete" if report.dry_run else "Deleted"
        print(
            f"{verb} {report.deleted} artifact(s) "
            f"({report.deleted_bytes} bytes) created before {report.cutoff.isoformat()}."
        )
        if report.failed:
            print(
                f"Failed to delete {report.failed} artifact(s); they will be retried.",
                file=sys.stderr,
            )


def main() -> None:
    parser = argparse.ArgumentParser(description="AI DevSecOps service administration")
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

    prune_parser = subparsers.add_parser(
        "prune-artifacts",
        help="Delete SARIF/SBOM artifacts older than a retention window",
    )
    prune_parser.add_argument("--retention-days", required=True, type=int)
    prune_parser.add_argument("--tenant", default=None, help="Limit to one tenant slug")
    prune_parser.add_argument("--dry-run", action="store_true")
    prune_parser.add_argument("--batch-size", type=int, default=200)

    args = parser.parse_args()
    try:
        asyncio.run(_dispatch(args))
    except (BootstrapError, RetentionError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc


if __name__ == "__main__":
    main()
