"""Pydantic request and response models for the service API."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from ..service.llm import normalize_digest
from ..service.rbac import Role

_SUPPORTED_REMEDIATION = Literal["open", "in_progress", "fixed", "accepted"]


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


class SessionRequest(BaseModel):
    token: str = Field(min_length=10)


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


class ErrorResponse(BaseModel):
    detail: str


def payload_response(payload: dict[str, Any]) -> dict[str, Any]:
    """Return evidence JSON unchanged for API responses."""
    return payload
