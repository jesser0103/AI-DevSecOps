"""Shared service package: configuration, database, auth, evidence, and queue.

Exports are lazy so the scanner container can import
``security_py.service.scan_cli`` without installing the database and web stack.
"""

from __future__ import annotations

from importlib import import_module
from typing import Any

_EXPORTS = {
    "ConfigurationError": ".config",
    "ScanPathError": ".config",
    "ServiceSettings": ".config",
    "EVIDENCE_SCHEMA_VERSION": ".evidence",
    "EvidenceVerification": ".evidence",
    "build_scan_evidence": ".evidence",
    "verify_scan_evidence": ".evidence",
    "Base": ".models",
    "Evidence": ".models",
    "Finding": ".models",
    "Membership": ".models",
    "Override": ".models",
    "Repository": ".models",
    "ScanJob": ".models",
    "Tenant": ".models",
    "Permission": ".rbac",
    "Role": ".rbac",
    "has_permission": ".rbac",
    "permissions_for": ".rbac",
}

__all__ = [
    "EVIDENCE_SCHEMA_VERSION",
    "Base",
    "ConfigurationError",
    "Evidence",
    "EvidenceVerification",
    "Finding",
    "Membership",
    "Override",
    "Permission",
    "Repository",
    "Role",
    "ScanJob",
    "ScanPathError",
    "ServiceSettings",
    "Tenant",
    "build_scan_evidence",
    "has_permission",
    "permissions_for",
    "verify_scan_evidence",
]


def __getattr__(name: str) -> Any:
    module_name = _EXPORTS.get(name)
    if module_name is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    value = getattr(import_module(module_name, __name__), name)
    globals()[name] = value
    return value
