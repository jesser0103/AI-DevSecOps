"""Shared service package: configuration, database, auth, evidence, and queue."""

from .config import ConfigurationError, ScanPathError, ServiceSettings
from .evidence import (
    EVIDENCE_SCHEMA_VERSION,
    EvidenceVerification,
    build_scan_evidence,
    verify_scan_evidence,
)
from .models import (
    Base,
    Evidence,
    Finding,
    Membership,
    Override,
    Repository,
    ScanJob,
    Tenant,
)
from .rbac import Permission, Role, has_permission, permissions_for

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
