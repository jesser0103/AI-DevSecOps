"""Tests for digest-backed security receipts and tamper verification."""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path
from typing import Any

import pytest

from scripts.create_security_receipt import create_security_receipt
from security_py.core.suppressions import Suppression
from security_py.receipts import (
    ReceiptVerificationError,
    compute_receipt_digest,
    load_and_verify_receipt,
    verify_security_receipt,
)


def _sarif_doc(*results: dict[str, Any]) -> str:
    return json.dumps(
        {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {"driver": {"name": "security_py", "rules": []}},
                    "results": list(results),
                }
            ],
        }
    )


def _build_bundle(
    tmp_path: Path,
    *,
    custom_sarif_text: str | None = None,
    trivy_sarif_text: str | None = None,
) -> dict[str, Any]:
    artifacts = [
        tmp_path / "security_py-1.0.0-py3-none-any.whl",
        tmp_path / "security_py-1.0.0.tar.gz",
    ]
    artifacts[0].write_bytes(b"wheel-bytes-v1")
    artifacts[1].write_bytes(b"sdist-bytes-v1")

    custom_sarif = tmp_path / "custom.sarif"
    custom_sarif.write_text(
        custom_sarif_text if custom_sarif_text is not None else _sarif_doc(),
        encoding="utf-8",
    )
    trivy_sarif = tmp_path / "trivy.sarif"
    trivy_sarif.write_text(
        trivy_sarif_text if trivy_sarif_text is not None else _sarif_doc(),
        encoding="utf-8",
    )
    sbom = tmp_path / "sbom.cdx.json"
    sbom.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5"}), encoding="utf-8")
    return {
        "artifacts": artifacts,
        "custom_sarif": custom_sarif,
        "trivy_sarif": trivy_sarif,
        "sbom": sbom,
    }


def test_security_receipt_records_artifact_and_report_digests(tmp_path: Path) -> None:
    artifacts = [tmp_path / "security_py.whl", tmp_path / "security_py.tar.gz"]
    custom_sarif = tmp_path / "custom.sarif"
    trivy_sarif = tmp_path / "trivy.sarif"
    sbom = tmp_path / "sbom.cdx.json"
    files = [*artifacts, custom_sarif, trivy_sarif, sbom]
    for path in files:
        path.write_text(path.name, encoding="utf-8")

    receipt = create_security_receipt(
        commit_sha="a" * 40,
        source_tree_digest="sha256:" + ("b" * 64),
        rule_bundle_digest="sha256:" + ("c" * 64),
        trivy_version="0.70.0",
        artifacts=artifacts,
        custom_sarif=custom_sarif,
        trivy_sarif=trivy_sarif,
        sbom=sbom,
    )

    assert receipt["schema_version"] == "1.0"
    assert receipt["scanner"]["rule_bundle_digest"] == "sha256:" + ("c" * 64)
    assert receipt["scanner"]["version"] == "security_py 1.0.0; Trivy 0.70.0"
    assert receipt["decision"] == "APPROVE"
    assert receipt["model"]["name"] == "not-invoked"
    assert receipt["reports"]["sarif_digest"] == (
        "sha256:" + sha256(custom_sarif.read_bytes()).hexdigest()
    )
    assert receipt["reports"]["trivy_sarif_digest"] == (
        "sha256:" + sha256(trivy_sarif.read_bytes()).hexdigest()
    )
    assert receipt["reports"]["sbom_digest"] == ("sha256:" + sha256(sbom.read_bytes()).hexdigest())
    assert receipt["artifacts"]["security_py.whl"] == (
        "sha256:" + sha256(artifacts[0].read_bytes()).hexdigest()
    )
    assert verify_security_receipt(
        receipt,
        artifacts=artifacts,
        custom_sarif=custom_sarif,
        trivy_sarif=trivy_sarif,
        sbom=sbom,
    ).valid


@pytest.mark.parametrize(
    ("sarif_result", "expected_decision"),
    [
        (None, "APPROVE"),
        (
            {
                "ruleId": "AIDSO-STYLE-001",
                "level": "warning",
                "properties": {"severity": "MEDIUM"},
            },
            "MANUAL_REVIEW",
        ),
        (
            {
                "ruleId": "AIDSO-CMD-002",
                "level": "error",
                "properties": {"severity": "CRITICAL"},
            },
            "BLOCK",
        ),
    ],
)
def test_receipt_derives_decision_from_sarif_reports(
    tmp_path: Path,
    sarif_result: dict[str, Any] | None,
    expected_decision: str,
) -> None:
    sarif_text = _sarif_doc(sarif_result) if sarif_result else _sarif_doc()
    bundle = _build_bundle(tmp_path, custom_sarif_text=sarif_text)

    receipt = create_security_receipt(
        commit_sha="a" * 40,
        source_tree_digest="sha256:" + ("b" * 64),
        rule_bundle_digest="sha256:" + ("c" * 64),
        trivy_version="0.70.0",
        require_valid_sarif=True,
        **bundle,
    )

    assert receipt["decision"] == expected_decision
    verification = verify_security_receipt(receipt, **bundle)
    assert verification.valid is True
    assert verification.decision == expected_decision


def test_receipt_captures_suppressions_in_overrides_and_verifies(tmp_path: Path) -> None:
    bundle = _build_bundle(tmp_path)
    future_expiry = (datetime.now(UTC) + timedelta(days=30)).date().isoformat()
    suppression = Suppression.from_dict(
        {
            "rule_id": "AIDSO-TAINT-001",
            "file_pattern": "src/legacy.py",
            "line": 12,
            "owner": "appsec@example.com",
            "reason": "Scheduled removal in Q1 release",
            "expires_at": future_expiry,
            "ticket": "SEC-310",
        }
    )

    receipt = create_security_receipt(
        commit_sha="d" * 40,
        source_tree_digest="sha256:" + ("e" * 64),
        rule_bundle_digest="sha256:" + ("f" * 64),
        trivy_version="0.70.0",
        overrides=[suppression],
        require_valid_sarif=True,
        **bundle,
    )

    assert len(receipt["overrides"]) == 1
    override = receipt["overrides"][0]
    assert override["identity"] == "appsec@example.com"
    assert override["justification"] == "Scheduled removal in Q1 release"
    assert override["ticket"] == "SEC-310"
    assert override["expires_at"] == suppression.expires_at.isoformat()
    assert override["decision"] == "SUPPRESS_ALLOW"
    assert verify_security_receipt(receipt, **bundle).valid is True


def test_verification_rejects_modified_receipt_or_mismatched_digests(tmp_path: Path) -> None:
    bundle = _build_bundle(tmp_path)
    future_expiry = (datetime.now(UTC) + timedelta(days=10)).isoformat()
    receipt = create_security_receipt(
        commit_sha="1" * 40,
        source_tree_digest="sha256:" + ("2" * 64),
        rule_bundle_digest="sha256:" + ("3" * 64),
        trivy_version="0.70.0",
        overrides=[
            {
                "identity": "sec-lead@example.com",
                "justification": "Reviewed temporary waiver",
                "ticket": "SEC-401",
                "expires_at": future_expiry,
                "decision": "SUPPRESS_ALLOW",
            }
        ],
        **bundle,
    )

    # 1. Silently changing override justification without updating digest fails.
    tampered_override = json.loads(json.dumps(receipt))
    tampered_override["overrides"][0]["justification"] = "Silently expanded waiver"
    res_override = verify_security_receipt(tampered_override, **bundle)
    assert res_override.valid is False
    assert any("receipt_digest mismatch" in err for err in res_override.errors)

    # 2. Silently changing decision without updating digest fails.
    tampered_decision = json.loads(json.dumps(receipt))
    tampered_decision["decision"] = "BLOCK"
    assert verify_security_receipt(tampered_decision, **bundle).valid is False

    # 3. Silently modifying artifact file bytes fails artifact digest check.
    bundle["artifacts"][0].write_bytes(b"tampered-wheel-bytes")
    res_artifact = verify_security_receipt(receipt, **bundle)
    assert res_artifact.valid is False
    assert any("Artifact digest mismatch" in err for err in res_artifact.errors)

    # Restore wheel and tamper SBOM instead.
    bundle["artifacts"][0].write_bytes(b"wheel-bytes-v1")
    bundle["sbom"].write_text("{}", encoding="utf-8")
    res_sbom = verify_security_receipt(receipt, **bundle)
    assert res_sbom.valid is False
    assert any("reports.sbom_digest" in err for err in res_sbom.errors)


def test_strict_sarif_creation_rejects_malformed_reports(tmp_path: Path) -> None:
    bundle = _build_bundle(tmp_path, trivy_sarif_text="not-sarif")
    with pytest.raises(ReceiptVerificationError, match="Expected valid SARIF"):
        create_security_receipt(
            commit_sha="7" * 40,
            source_tree_digest="sha256:" + ("8" * 64),
            rule_bundle_digest="sha256:" + ("9" * 64),
            trivy_version="0.70.0",
            require_valid_sarif=True,
            **bundle,
        )


def test_verification_rejects_schema_errors_commit_mismatch_and_artifact_sets(
    tmp_path: Path,
) -> None:
    bundle = _build_bundle(tmp_path)
    receipt = create_security_receipt(
        commit_sha="a" * 40,
        source_tree_digest="sha256:" + ("b" * 64),
        rule_bundle_digest="sha256:" + ("c" * 64),
        trivy_version="0.70.0",
        **bundle,
    )

    wrong_schema = json.loads(json.dumps(receipt))
    wrong_schema["schema_version"] = "2.0"
    wrong_schema["receipt_digest"] = compute_receipt_digest(wrong_schema)
    schema_result = verify_security_receipt(wrong_schema, **bundle)
    assert schema_result.valid is False
    assert any("Unsupported schema_version" in error for error in schema_result.errors)

    commit_result = verify_security_receipt(receipt, expected_commit_sha="f" * 40, **bundle)
    assert commit_result.valid is False
    assert any("commit_sha mismatch" in error for error in commit_result.errors)

    missing_artifact = verify_security_receipt(
        receipt,
        artifacts=bundle["artifacts"][:1],
        custom_sarif=bundle["custom_sarif"],
        trivy_sarif=bundle["trivy_sarif"],
        sbom=bundle["sbom"],
    )
    assert missing_artifact.valid is False
    assert any(
        "Missing expected distribution artifacts" in error for error in missing_artifact.errors
    )


def test_verification_rejects_expired_override_and_contradictory_sarif_even_if_rehashed(
    tmp_path: Path,
) -> None:
    blocking_sarif = _sarif_doc(
        {
            "ruleId": "AIDSO-CMD-002",
            "level": "error",
            "properties": {"severity": "CRITICAL"},
        }
    )
    bundle = _build_bundle(tmp_path, custom_sarif_text=blocking_sarif)
    receipt = create_security_receipt(
        commit_sha="4" * 40,
        source_tree_digest="sha256:" + ("5" * 64),
        rule_bundle_digest="sha256:" + ("6" * 64),
        trivy_version="0.70.0",
        **bundle,
    )
    assert receipt["decision"] == "BLOCK"

    # Re-hash a forged APPROVE receipt carrying an already-expired waiver.
    forged = dict(receipt)
    forged["decision"] = "APPROVE"
    forged["overrides"] = [
        {
            "type": "suppression",
            "identity": "attester@example.com",
            "justification": "Backdated waiver",
            "ticket": "SEC-999",
            "expires_at": (datetime.now(UTC) - timedelta(days=5)).isoformat(),
            "decision": "SUPPRESS_ALLOW",
        }
    ]
    forged["receipt_digest"] = compute_receipt_digest(forged)

    with pytest.raises(ReceiptVerificationError):
        verify_security_receipt(forged, raise_on_error=True, **bundle)

    # A re-hashed downgrade from BLOCK to MANUAL_REVIEW must also fail.
    downgraded = json.loads(json.dumps(receipt))
    downgraded["decision"] = "MANUAL_REVIEW"
    downgraded["receipt_digest"] = compute_receipt_digest(downgraded)
    downgraded_result = verify_security_receipt(downgraded, **bundle)
    assert downgraded_result.valid is False
    assert any("must be 'BLOCK'" in error for error in downgraded_result.errors)


def test_verification_rejects_approve_with_review_findings(tmp_path: Path) -> None:
    review_sarif = _sarif_doc(
        {
            "ruleId": "AIDSO-STYLE-001",
            "level": "warning",
            "properties": {"severity": "MEDIUM"},
        }
    )
    bundle = _build_bundle(tmp_path, custom_sarif_text=review_sarif)
    receipt = create_security_receipt(
        commit_sha="d" * 40,
        source_tree_digest="sha256:" + ("e" * 64),
        rule_bundle_digest="sha256:" + ("f" * 64),
        trivy_version="0.70.0",
        decision="APPROVE",
        require_valid_sarif=True,
        **bundle,
    )

    result = verify_security_receipt(receipt, **bundle)
    assert result.valid is False
    assert any("requiring review" in error for error in result.errors)


def test_cli_create_and_verify_round_trip(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parents[1]
    bundle = _build_bundle(tmp_path)
    suppressions_file = tmp_path / "suppressions.json"
    future_date = (datetime.now(UTC) + timedelta(days=20)).date().isoformat()
    suppressions_file.write_text(
        json.dumps(
            {
                "suppressions": [
                    {
                        "rule_id": "AIDSO-TAINT-001",
                        "file_pattern": "src/legacy.py",
                        "line": 4,
                        "owner": "sec-ops@example.com",
                        "reason": "Tracking remediation sprint",
                        "expires_at": future_date,
                        "ticket": "SEC-712",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    receipt_path = tmp_path / "security-receipt.json"
    commit_sha = subprocess.check_output(
        ["git", "rev-parse", "HEAD"],
        cwd=repo_root,
        text=True,
    ).strip()

    subprocess.run(
        [
            sys.executable,
            str(repo_root / "scripts" / "create_security_receipt.py"),
            "--commit-sha",
            commit_sha,
            "--trivy-version",
            "0.70.0",
            "--artifact",
            str(bundle["artifacts"][0]),
            "--artifact",
            str(bundle["artifacts"][1]),
            "--custom-sarif",
            str(bundle["custom_sarif"]),
            "--trivy-sarif",
            str(bundle["trivy_sarif"]),
            "--sbom",
            str(bundle["sbom"]),
            "--suppressions",
            str(suppressions_file),
            "--strict-sarif",
            "--output",
            str(receipt_path),
        ],
        cwd=repo_root,
        check=True,
        capture_output=True,
        text=True,
    )

    assert load_and_verify_receipt(receipt_path, expected_commit_sha=commit_sha, **bundle).valid

    verify_ok = subprocess.run(
        [
            sys.executable,
            "-m",
            "security_py.receipts",
            "verify",
            "--receipt",
            str(receipt_path),
            "--commit-sha",
            commit_sha,
            "--artifact",
            str(bundle["artifacts"][0]),
            "--artifact",
            str(bundle["artifacts"][1]),
            "--custom-sarif",
            str(bundle["custom_sarif"]),
            "--trivy-sarif",
            str(bundle["trivy_sarif"]),
            "--sbom",
            str(bundle["sbom"]),
        ],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=False,
    )
    assert verify_ok.returncode == 0
    assert json.loads(verify_ok.stdout)["valid"] is True

    # Tamper receipt file on disk and confirm CLI verification fails closed.
    tampered_payload = json.loads(receipt_path.read_text(encoding="utf-8"))
    tampered_payload["decision"] = "BLOCK"
    receipt_path.write_text(json.dumps(tampered_payload), encoding="utf-8")

    verify_bad = subprocess.run(
        [
            sys.executable,
            "-m",
            "security_py.receipts",
            "verify",
            "--receipt",
            str(receipt_path),
            "--commit-sha",
            commit_sha,
            "--artifact",
            str(bundle["artifacts"][0]),
            "--artifact",
            str(bundle["artifacts"][1]),
            "--custom-sarif",
            str(bundle["custom_sarif"]),
            "--trivy-sarif",
            str(bundle["trivy_sarif"]),
            "--sbom",
            str(bundle["sbom"]),
        ],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=False,
    )
    assert verify_bad.returncode == 1
    assert json.loads(verify_bad.stdout)["valid"] is False
