"""Unit tests for digest-backed scan evidence."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from security_py.receipts.receipt import compute_receipt_digest
from security_py.service.evidence import (
    build_scan_evidence,
    derive_decision,
    verify_scan_evidence,
)


def _finding(
    *,
    severity: str = "CRITICAL",
    rule_id: str = "LLM02-001",
    status: str = "open",
) -> dict[str, Any]:
    return {
        "rule_id": rule_id,
        "severity": severity,
        "category": "LLM02",
        "title": "Use of eval()",
        "message": "Arbitrary code execution",
        "file": "app.py",
        "line": 2,
        "remediation": "Use ast.literal_eval",
        "fingerprint": "f" * 64,
        "status": status,
    }


def _evidence(findings: list[dict[str, Any]], overrides: list[dict[str, Any]] | None = None):
    return build_scan_evidence(
        tenant_id="tenant-1",
        repository="demo",
        commit_sha="a" * 40,
        scan_job_id="job-1",
        source_tree_digest="sha256:" + "1" * 64,
        findings=findings,
        sarif={"version": "2.1.0", "runs": []},
        overrides=overrides or [],
        scanner_version="1.0.0",
    )


def test_decision_rules() -> None:
    assert derive_decision([]) == "APPROVE"
    assert derive_decision([_finding(severity="LOW")]) == "MANUAL_REVIEW"
    assert derive_decision([_finding(severity="HIGH")]) == "BLOCK"
    assert derive_decision([_finding(severity="CRITICAL")]) == "BLOCK"
    assert derive_decision([_finding(severity="CRITICAL", status="suppressed")]) == "APPROVE"


def test_valid_evidence_verifies() -> None:
    payload = _evidence([_finding()])
    result = verify_scan_evidence(payload, expected_findings=[_finding()])
    assert result.valid, result.errors
    assert result.decision == "BLOCK"


def test_modified_finding_fails_verification() -> None:
    payload = _evidence([_finding()])
    tampered = dict(payload)
    tampered["findings"] = [{**_finding(), "severity": "LOW"}]
    result = verify_scan_evidence(tampered)
    assert not result.valid
    assert any("findings_digest" in error for error in result.errors)


def test_rehashed_decision_downgrade_still_fails() -> None:
    payload = _evidence([_finding()])
    tampered = dict(payload)
    tampered["decision"] = "APPROVE"
    tampered["receipt_digest"] = compute_receipt_digest(tampered)

    result = verify_scan_evidence(tampered)
    assert not result.valid
    assert any("contradicts findings" in error for error in result.errors)


def test_evidence_must_match_stored_findings() -> None:
    payload = _evidence([_finding()])
    different = [{**_finding(), "line": 99}]
    result = verify_scan_evidence(payload, expected_findings=different)
    assert not result.valid
    assert any("stored findings" in error for error in result.errors)


def test_override_must_be_active_when_scan_ran() -> None:
    created_at = datetime.now(UTC)
    expired = {
        "rule_id": "LLM02-001",
        "file_pattern": "*",
        "owner": "alice",
        "reason": "legacy",
        "ticket": "SEC-1",
        "expires_at": (created_at - timedelta(days=1)).isoformat(),
    }
    payload = build_scan_evidence(
        tenant_id="tenant-1",
        repository="demo",
        commit_sha="a" * 40,
        scan_job_id="job-1",
        source_tree_digest="sha256:" + "1" * 64,
        findings=[_finding(status="suppressed")],
        sarif={"version": "2.1.0", "runs": []},
        overrides=[expired],
        scanner_version="1.0.0",
        created_at=created_at,
    )
    result = verify_scan_evidence(payload)
    assert not result.valid
    assert any("already expired" in error for error in result.errors)
