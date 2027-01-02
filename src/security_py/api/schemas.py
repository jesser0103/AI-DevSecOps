"""Pydantic request and response models for the service API."""

from __future__ import annotations

import re
import uuid
from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from ..service.llm import normalize_digest
from ..service.rbac import Role

_SUPPORTED_REMEDIATION = Literal["open", "in_progress", "fixed", "accepted"]
_POLICY_REPORT_API_VERSION = r"^wgpolicyk8s\.io/[a-z0-9]+$"
_DNS_SUBDOMAIN = r"^[a-z0-9](?:[-a-z0-9.]*[a-z0-9])?$"
_DNS_LABEL = r"^[a-z0-9](?:[-a-z0-9]*[a-z0-9])?$"
_POLICY_NAME = r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$"
_POLICY_RULE_NAME = r"^(?:[A-Za-z0-9][A-Za-z0-9._:/-]{0,127})?$"
_POLICY_SEVERITY = r"^[A-Za-z0-9_-]{1,32}$"
_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")


def _clean_optional_text(value: str | None) -> str | None:
    if value is None:
        return None
    cleaned = " ".join(_CONTROL_CHARS.sub(" ", value).split())
    return cleaned or None


class PolicyReportResultInput(BaseModel):
    """One Kyverno policy result after sanitization by the forwarder."""

    model_config = ConfigDict(extra="forbid")

    policy: str = Field(min_length=1, max_length=128, pattern=_POLICY_NAME)
    rule: str = Field(default="", max_length=128, pattern=_POLICY_RULE_NAME)
    result: Literal["pass", "fail", "warn", "error", "skip"]
    severity: str | None = Field(default=None, max_length=32, pattern=_POLICY_SEVERITY)
    message: str = Field(default="", max_length=2000)

    @field_validator("policy", "rule", "severity", "message", mode="before")
    @classmethod
    def _sanitize_text(cls, value: Any) -> Any:
        if value is None:
            return None
        if not isinstance(value, str):
            return value
        return " ".join(_CONTROL_CHARS.sub(" ", value).split())

    @field_validator("severity")
    @classmethod
    def _empty_severity_is_none(cls, value: str | None) -> str | None:
        return value or None


class PolicyReportScopeInput(BaseModel):
    """Kubernetes resource reference for a policy report."""

    model_config = ConfigDict(extra="forbid")

    api_version: str | None = Field(default=None, max_length=120)
    kind: str | None = Field(default=None, max_length=120)
    name: str | None = Field(default=None, max_length=253)
    namespace: str | None = Field(default=None, max_length=64)

    @field_validator("api_version", "kind", "name", "namespace", mode="before")
    @classmethod
    def _sanitize_scope_text(cls, value: Any) -> Any:
        if value is None or not isinstance(value, str):
            return value
        return _clean_optional_text(value)


class PolicyReportInput(BaseModel):
    """Normalized PolicyReport payload accepted from the forwarder."""

    model_config = ConfigDict(extra="forbid")

    api_version: str = Field(min_length=1, max_length=120, pattern=_POLICY_REPORT_API_VERSION)
    kind: Literal["PolicyReport", "ClusterPolicyReport"]
    name: str = Field(min_length=1, max_length=253, pattern=_DNS_SUBDOMAIN)
    namespace: str | None = Field(default=None, max_length=63, pattern=_DNS_LABEL)
    scope: PolicyReportScopeInput | None = None
    results: list[PolicyReportResultInput] = Field(default_factory=list, max_length=500)

    @model_validator(mode="after")
    def _namespace_matches_kind(self) -> PolicyReportInput:
        if self.kind == "PolicyReport" and self.namespace is None:
            raise ValueError("namespace is required for PolicyReport")
        if self.kind == "ClusterPolicyReport" and self.namespace is not None:
            raise ValueError("namespace must be null for ClusterPolicyReport")
        return self


class PolicyReportIngestRequest(BaseModel):
    """A batch of forwarded policy reports."""

    model_config = ConfigDict(extra="forbid")

    reports: list[PolicyReportInput] = Field(min_length=1, max_length=100)


class PolicyReportScopeResponse(BaseModel):
    api_version: str | None = None
    kind: str | None = None
    name: str | None = None
    namespace: str | None = None


class PolicyReportCounts(BaseModel):
    passed: int
    failed: int
    warned: int
    errored: int
    skipped: int
    total: int


class PolicyReportResultResponse(BaseModel):
    policy: str
    rule: str
    result: str
    severity: str | None = None
    message: str


class PolicyReportSummaryResponse(BaseModel):
    id: uuid.UUID
    api_version: str
    kind: str
    namespace: str | None
    name: str
    scope: PolicyReportScopeResponse
    counts: PolicyReportCounts
    report_digest: str
    received_by: str
    received_at: datetime
    updated_at: datetime


class PolicyReportResponse(PolicyReportSummaryResponse):
    results: list[PolicyReportResultResponse]


class PolicyReportIngestResult(BaseModel):
    report: PolicyReportSummaryResponse
    outcome: Literal["created", "updated", "unchanged"]


class PolicyReportIngestResponse(BaseModel):
    received: int
    created: int
    updated: int
    unchanged: int
    reports: list[PolicyReportIngestResult]


class PolicyReportNamespaceSummary(BaseModel):
    namespace: str | None
    reports: int
    failing_reports: int
    failed_checks: int
    warned_checks: int
    errored_checks: int


class PolicyReportViolation(BaseModel):
    report: str
    namespace: str | None
    policy: str
    rule: str
    result: str
    severity: str | None = None
    message: str
    scope_kind: str | None = None
    scope_name: str | None = None
    scope_namespace: str | None = None


class PolicyReportDashboard(BaseModel):
    total_reports: int
    compliant_reports: int
    failing_reports: int
    error_reports: int
    failed_checks: int
    warned_checks: int
    errored_checks: int
    violations: list[PolicyReportViolation]
    namespaces: list[PolicyReportNamespaceSummary]


class Page[T](BaseModel):
    """Offset-paginated collection envelope."""

    items: list[T]
    total: int
    limit: int
    offset: int
    has_more: bool

    @classmethod
    def build(
        cls,
        items: list[T],
        *,
        total: int,
        limit: int,
        offset: int,
    ) -> Page[T]:
        return cls(
            items=items,
            total=total,
            limit=limit,
            offset=offset,
            has_more=offset + len(items) < total,
        )


class MemberCreate(BaseModel):
    subject: str = Field(min_length=1, max_length=200)
    role: Role

    @field_validator("subject")
    @classmethod
    def _strip_subject(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("subject must not be blank")
        return stripped


class MemberUpdate(BaseModel):
    role: Role


class MemberResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    subject: str
    role: str
    created_at: datetime


class MeResponse(BaseModel):
    subject: str
    email: str | None = None


class TenantMembershipResponse(BaseModel):
    slug: str
    name: str
    role: str


class CsrfResponse(BaseModel):
    csrf_token: str


class AuthConfigResponse(BaseModel):
    oidc_enabled: bool
    dev_login_enabled: bool


class SessionRequest(BaseModel):
    token: str = Field(min_length=10)


class AuditEventResponse(BaseModel):
    id: uuid.UUID
    actor: str
    action: str
    resource_type: str
    resource_id: str | None = None
    detail: dict[str, Any]
    created_at: datetime


class RepositoryCreate(BaseModel):
    slug: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{0,63}$")
    source_path: str | None = Field(default=None, min_length=1, max_length=1024)
    clone_url: str | None = Field(default=None, min_length=1, max_length=2048)
    default_branch: str = Field(default="main", min_length=1, max_length=120)

    @model_validator(mode="after")
    def _exactly_one_source(self) -> RepositoryCreate:
        if (self.source_path is None) == (self.clone_url is None):
            raise ValueError("Configure exactly one of source_path or clone_url")
        return self


class RepositoryResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    slug: str
    default_branch: str
    created_at: datetime


class ModelMetadataInput(BaseModel):
    """Model identity supplied by a pipeline that already ran Layer 4."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=120)
    digest: str | None = None
    policy_version: str | None = Field(default=None, min_length=1, max_length=120)
    provider: str | None = Field(default=None, min_length=1, max_length=60)
    family: str | None = Field(default=None, min_length=1, max_length=60)
    parameter_size: str | None = Field(default=None, min_length=1, max_length=40)
    quantization: str | None = Field(default=None, min_length=1, max_length=60)

    @field_validator("digest")
    @classmethod
    def _normalize_digest(cls, value: str | None) -> str | None:
        return normalize_digest(value, field_name="model.digest")

    @model_validator(mode="after")
    def _not_invoked_has_no_digest(self) -> ModelMetadataInput:
        if self.name == "not-invoked" and self.digest is not None:
            raise ValueError("model.digest must be null when the model is not invoked")
        return self


class ScanCreate(BaseModel):
    commit_sha: str = Field(min_length=7, max_length=64, pattern=r"^[0-9a-fA-F]+$")
    model: ModelMetadataInput | None = None

    @field_validator("commit_sha")
    @classmethod
    def _lowercase(cls, value: str) -> str:
        return value.lower()


class ScanJobResponse(BaseModel):
    id: uuid.UUID
    repository: str
    commit_sha: str
    status: str
    attempts: int
    error: str | None = None
    decision: str | None = None
    evidence_id: uuid.UUID | None = None
    evidence_verified: bool | None = None
    created_at: datetime
    updated_at: datetime


class FindingResponse(BaseModel):
    id: uuid.UUID
    repository: str
    rule_id: str
    severity: str
    category: str
    title: str
    message: str
    file: str
    line: int
    remediation: str
    fingerprint: str
    status: str
    remediation_status: str
    scan_job_id: uuid.UUID
    commit_sha: str
    receipt_id: uuid.UUID | None = None
    created_at: datetime


class FindingUpdate(BaseModel):
    remediation_status: _SUPPORTED_REMEDIATION
    note: str | None = Field(default=None, max_length=300)

    @field_validator("note")
    @classmethod
    def _clean_note(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = " ".join(value.split())
        return cleaned[:300] or None


class OverrideCreate(BaseModel):
    rule_id: str = Field(min_length=1, max_length=120)
    file_pattern: str = Field(default="*", min_length=1, max_length=512)
    owner: str = Field(min_length=1, max_length=200)
    reason: str = Field(min_length=1, max_length=2000)
    ticket: str = Field(min_length=1, max_length=120)
    expires_at: datetime
    repository: str | None = Field(default=None, max_length=120)

    @field_validator("expires_at")
    @classmethod
    def _future_and_aware(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            value = value.replace(tzinfo=UTC)
        if value <= datetime.now(UTC):
            raise ValueError("expires_at must be in the future")
        return value


class OverrideResponse(BaseModel):
    id: uuid.UUID
    repository: str | None = None
    rule_id: str
    file_pattern: str
    owner: str
    reason: str
    ticket: str
    expires_at: datetime
    created_by: str
    created_at: datetime
    revoked_at: datetime | None = None


class VerifyResponse(BaseModel):
    valid: bool
    decision: str | None
    errors: list[str] = Field(default_factory=list)


class ArtifactResponse(BaseModel):
    id: uuid.UUID
    scan_job_id: uuid.UUID
    repository: str
    commit_sha: str
    kind: str
    media_type: str
    digest: str
    size_bytes: int
    created_at: datetime
    download_url: str


class RepositoryRisk(BaseModel):
    repository: str
    total_findings: int
    blocking_findings: int
    suppressed_findings: int
    last_scan_commit: str | None = None
    last_scan_decision: str | None = None
    evidence_verified: bool | None = None


class BlockingFinding(BaseModel):
    id: uuid.UUID
    repository: str
    rule_id: str
    severity: str
    title: str
    file: str
    line: int
    commit_sha: str
    receipt_id: uuid.UUID | None = None
    remediation_status: str


class ModelUsage(BaseModel):
    name: str
    digest: str | None = None
    policy_version: str | None = None
    scans: int


class ExpiringOverride(BaseModel):
    id: uuid.UUID
    repository: str | None = None
    rule_id: str
    owner: str
    expires_at: datetime


class EvidenceSummary(BaseModel):
    verified: int
    invalid: int


class DashboardResponse(BaseModel):
    tenant: str
    generated_at: datetime
    repositories: list[RepositoryRisk]
    blocking_findings: list[BlockingFinding]
    expiring_overrides: list[ExpiringOverride]
    llm_invocations: int
    models: list[ModelUsage]
    model_drift: bool
    evidence: EvidenceSummary
    policy_reports: PolicyReportDashboard


class ErrorResponse(BaseModel):
    detail: str


def payload_response(payload: dict[str, Any]) -> dict[str, Any]:
    """Return evidence JSON unchanged for API responses."""
    return payload
