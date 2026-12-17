"""Role-based access control for the shared service."""

from __future__ import annotations

from enum import StrEnum


class Role(StrEnum):
    """Tenant-scoped roles, from least to most privileged."""

    DEVELOPER = "developer"
    REVIEWER = "reviewer"
    SECURITY_ENGINEER = "security_engineer"
    ADMINISTRATOR = "administrator"


class Permission(StrEnum):
    """Fine-grained permissions checked by API routes and the worker."""

    SCAN_CREATE = "scan:create"
    SCAN_READ = "scan:read"
    FINDING_READ = "finding:read"
    FINDING_UPDATE = "finding:update"
    OVERRIDE_READ = "override:read"
    OVERRIDE_MANAGE = "override:manage"
    POLICY_REPORT_READ = "policy_report:read"
    POLICY_REPORT_WRITE = "policy_report:write"
    RECEIPT_READ = "receipt:read"
    REPOSITORY_MANAGE = "repository:manage"
    MEMBER_MANAGE = "member:manage"
    DASHBOARD_READ = "dashboard:read"


_DEVELOPER_PERMISSIONS = frozenset(
    {
        Permission.SCAN_CREATE,
        Permission.SCAN_READ,
        Permission.FINDING_READ,
        Permission.OVERRIDE_READ,
        Permission.POLICY_REPORT_READ,
        Permission.RECEIPT_READ,
        Permission.DASHBOARD_READ,
    }
)

_REVIEWER_PERMISSIONS = _DEVELOPER_PERMISSIONS | frozenset(
    {
        Permission.FINDING_UPDATE,
        Permission.OVERRIDE_MANAGE,
    }
)

_SECURITY_ENGINEER_PERMISSIONS = _REVIEWER_PERMISSIONS | frozenset(
    {
        Permission.POLICY_REPORT_WRITE,
        Permission.REPOSITORY_MANAGE,
    }
)

_ADMINISTRATOR_PERMISSIONS = _SECURITY_ENGINEER_PERMISSIONS | frozenset(
    {
        Permission.MEMBER_MANAGE,
    }
)

ROLE_PERMISSIONS: dict[Role, frozenset[Permission]] = {
    Role.DEVELOPER: _DEVELOPER_PERMISSIONS,
    Role.REVIEWER: _REVIEWER_PERMISSIONS,
    Role.SECURITY_ENGINEER: _SECURITY_ENGINEER_PERMISSIONS,
    Role.ADMINISTRATOR: _ADMINISTRATOR_PERMISSIONS,
}


class UnknownRoleError(ValueError):
    """Raised when a database row contains an unknown role."""


def parse_role(value: str) -> Role:
    """Parse a stored role, raising a clear error for corrupt data."""
    try:
        return Role(value)
    except ValueError as exc:
        raise UnknownRoleError(f"Unknown role stored in database: {value!r}") from exc


def permissions_for(role: Role) -> frozenset[Permission]:
    """Return the immutable permission set for a role."""
    return ROLE_PERMISSIONS[role]


def has_permission(role: Role, permission: Permission) -> bool:
    """Return whether ``role`` grants ``permission``."""
    return permission in ROLE_PERMISSIONS[role]
