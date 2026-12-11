"""Digest-backed evidence for a shared scan.

The release receipt in :mod:`security_py.receipts` binds distributions, SBOM, and
SARIF. A service scan has different inputs, so it records its own immutable
evidence document with the same tamper-evident properties:

* a canonical ``receipt_digest`` over the whole document;
* digests over the findings and generated SARIF;
* a decision derived from the findings (never taken on trust);
* a snapshot of the overrides that were active at scan time.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from ..receipts.receipt import compute_receipt_digest
from ..types.violations import Severity
from .artifacts import ARTIFACT_KINDS
from .llm import NOT_INVOKED_MODEL, AIAuditSummary, ModelMetadata

EVIDENCE_SCHEMA_VERSION = "scan-evidence/1.0"
ALLOWED_DECISIONS = frozenset({"APPROVE", "MANUAL_REVIEW", "BLOCK"})
_BLOCKING_SEVERITIES = frozenset({Severity.CRITICAL.value, Severity.HIGH.value})


@dataclass(frozen=True)
class EvidenceVerification:
    """Result of re-checking an evidence document."""

    valid: bool
    decision: str | None
    errors: list[str] = field(default_factory=list)


def canonical_digest(value: Any) -> str:
    """Return a stable SHA-256 digest over JSON-compatible data."""
    canonical = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return f"sha256:{hashlib.sha256(canonical.encode('utf-8')).hexdigest()}"


def derive_decision(findings: Sequence[Mapping[str, Any]]) -> str:
    """Derive APPROVE, MANUAL_REVIEW, or BLOCK from unsuppressed findings."""
    active = [finding for finding in findings if finding.get("status") != "suppressed"]
    severities = {str(finding.get("severity", "")).upper() for finding in active}
    if severities & _BLOCKING_SEVERITIES:
        return "BLOCK"
    if any(severity for severity in severities):
        return "MANUAL_REVIEW"
    return "APPROVE"


def severity_counts(findings: Sequence[Mapping[str, Any]]) -> dict[str, int]:
    """Count findings by severity, always returning every key."""
    counts = {severity.value: 0 for severity in Severity}
    for finding in findings:
        severity = str(finding.get("severity", "")).upper()
        if severity in counts:
            counts[severity] += 1
    return counts


def build_scan_evidence(
    *,
    tenant_id: str,
    repository: str,
    commit_sha: str,
    scan_job_id: str,
    source_tree_digest: str,
    findings: Sequence[Mapping[str, Any]],
    sarif: Mapping[str, Any],
    overrides: Sequence[Mapping[str, Any]],
    scanner_version: str,
    artifacts: Sequence[Mapping[str, Any]] = (),
    model: Mapping[str, Any] | None = None,
    ai: Mapping[str, Any] | None = None,
    created_at: datetime | None = None,
) -> dict[str, Any]:
    """Build the immutable evidence document for one queued scan."""
    timestamp = (created_at or datetime.now(UTC)).isoformat(timespec="seconds")
    decision = derive_decision(findings)
    model_metadata = ModelMetadata.from_mapping(model) if model is not None else NOT_INVOKED_MODEL
    ai_summary = AIAuditSummary.from_mapping(ai) if ai is not None else AIAuditSummary()
    layers = ["deterministic", "semantic", "operational"]
    if model_metadata.invoked:
        layers.append("ai")
    payload: dict[str, Any] = {
        "schema_version": EVIDENCE_SCHEMA_VERSION,
        "tenant_id": tenant_id,
        "repository": repository,
        "commit_sha": commit_sha,
        "scan_job_id": scan_job_id,
        "source_tree_digest": source_tree_digest,
        "scanner": {
            "name": "security_py",
            "version": scanner_version,
            "layers": layers,
        },
        "model": model_metadata.as_evidence(),
        "ai": ai_summary.as_evidence(),
        "counts": severity_counts(findings),
        "findings": [dict(finding) for finding in findings],
        "findings_digest": canonical_digest([dict(finding) for finding in findings]),
        "sarif_digest": canonical_digest(dict(sarif)),
        "artifacts": [dict(artifact) for artifact in artifacts],
        "decision": decision,
        "overrides": [dict(override) for override in overrides],
        "created_at": timestamp,
    }
    payload["receipt_digest"] = compute_receipt_digest(payload)
    return payload


def _parse_timestamp(value: Any, field_name: str, errors: list[str]) -> datetime | None:
    if not isinstance(value, str):
        errors.append(f"{field_name} must be an ISO-8601 string")
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        errors.append(f"{field_name} is not a valid ISO-8601 timestamp")
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def verify_scan_evidence(
    payload: Any,
    *,
    expected_findings: Sequence[Mapping[str, Any]] | None = None,
) -> EvidenceVerification:
    """Re-check an evidence document, including a re-derivation of its decision."""
    errors: list[str] = []
    if not isinstance(payload, Mapping):
        return EvidenceVerification(
            valid=False, decision=None, errors=["Evidence must be an object"]
        )

    if payload.get("schema_version") != EVIDENCE_SCHEMA_VERSION:
        errors.append(f"Unsupported evidence schema: {payload.get('schema_version')!r}")

    for key in (
        "tenant_id",
        "repository",
        "commit_sha",
        "scan_job_id",
        "source_tree_digest",
        "findings",
        "findings_digest",
        "sarif_digest",
        "decision",
        "overrides",
        "created_at",
        "receipt_digest",
    ):
        if key not in payload:
            errors.append(f"Missing required field: {key}")

    created_at = _parse_timestamp(payload.get("created_at"), "created_at", errors)

    findings_value = payload.get("findings")
    findings: list[Mapping[str, Any]] = []
    if not isinstance(findings_value, list):
        errors.append("findings must be a list")
    else:
        for index, finding in enumerate(findings_value):
            if not isinstance(finding, Mapping):
                errors.append(f"findings[{index}] must be an object")
                continue
            findings.append(finding)

    if isinstance(findings_value, list):
        if payload.get("findings_digest") != canonical_digest([dict(item) for item in findings]):
            errors.append("findings_digest does not match the recorded findings")
        if expected_findings is not None and canonical_digest(
            [dict(item) for item in expected_findings]
        ) != canonical_digest([dict(item) for item in findings]):
            errors.append("Evidence findings do not match the stored findings")

    artifacts_value = payload.get("artifacts", [])
    if not isinstance(artifacts_value, list):
        errors.append("artifacts must be a list")
    else:
        sarif_artifact_digests: set[str] = set()
        for index, artifact in enumerate(artifacts_value):
            if not isinstance(artifact, Mapping):
                errors.append(f"artifacts[{index}] must be an object")
                continue
            kind = artifact.get("kind")
            if kind not in ARTIFACT_KINDS:
                errors.append(f"artifacts[{index}] has an unsupported kind: {kind!r}")
            media_type = artifact.get("media_type")
            if not isinstance(media_type, str) or not media_type:
                errors.append(f"artifacts[{index}].media_type must be a non-empty string")
            digest = artifact.get("digest")
            if not isinstance(digest, str) or not digest.startswith("sha256:"):
                errors.append(f"artifacts[{index}].digest must be a sha256 digest")
            else:
                digest_hex = digest.removeprefix("sha256:")
                if len(digest_hex) != 64 or any(
                    character not in "0123456789abcdef" for character in digest_hex
                ):
                    errors.append(f"artifacts[{index}].digest is not a valid SHA-256 value")
                elif kind == "sarif":
                    sarif_artifact_digests.add(digest)
            size_bytes = artifact.get("size_bytes")
            if not isinstance(size_bytes, int) or isinstance(size_bytes, bool) or size_bytes < 0:
                errors.append(f"artifacts[{index}].size_bytes must be a non-negative integer")
        if sarif_artifact_digests and payload.get("sarif_digest") not in sarif_artifact_digests:
            errors.append("sarif_digest does not match the stored SARIF artifact")

    if "model" in payload:
        try:
            ModelMetadata.from_mapping(payload["model"])
        except (TypeError, ValueError) as exc:
            errors.append(str(exc))

    if "ai" in payload:
        try:
            AIAuditSummary.from_mapping(payload["ai"])
        except (TypeError, ValueError) as exc:
            errors.append(str(exc))

    expected_decision = derive_decision(findings)
    if payload.get("decision") != expected_decision:
        errors.append(
            f"decision {payload.get('decision')!r} contradicts findings ({expected_decision})"
        )

    if payload.get("receipt_digest") != compute_receipt_digest(payload):
        errors.append("receipt_digest does not match the evidence payload")

    overrides_value = payload.get("overrides")
    if isinstance(overrides_value, list):
        for index, override in enumerate(overrides_value):
            if not isinstance(override, Mapping):
                errors.append(f"overrides[{index}] must be an object")
                continue
            for key in ("rule_id", "owner", "reason", "ticket", "expires_at"):
                if not override.get(key):
                    errors.append(f"overrides[{index}] is missing {key}")
            expires_at = _parse_timestamp(
                override.get("expires_at"), f"overrides[{index}].expires_at", errors
            )
            if expires_at is not None and created_at is not None and expires_at <= created_at:
                errors.append(f"overrides[{index}] was already expired when the scan ran")
    else:
        errors.append("overrides must be a list")

    decision_value = payload.get("decision")
    decision = decision_value if isinstance(decision_value, str) else None
    if decision is not None and decision not in ALLOWED_DECISIONS:
        errors.append(f"Unknown decision: {decision!r}")

    return EvidenceVerification(valid=not errors, decision=decision, errors=errors)
