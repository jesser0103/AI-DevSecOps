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

    args = parser.parse_args()
    try:
        asyncio.run(_dispatch(args))
    except BootstrapError as exc:
        print(f"error: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc


if __name__ == "__main__":
    main()
