"""Tests for container image security receipts."""

from __future__ import annotations

import json
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from scripts.create_image_receipt import create_image_security_receipt
from security_py.receipts.image import (
    IMAGE_RECEIPT_PREDICATE_TYPE,
    ImageReceiptError,
    compute_image_receipt_digest,
    load_and_verify_image_receipt,
    main,
    verify_image_security_receipt,
)

IMAGE_REF = "ghcr.io/jesser0103/ai-devsecops@sha256:" + "a" * 64
WORKFLOW_REF = "https://github.com/jesser0103/AI-DevSecOps/.github/workflows/ci.yml@refs/heads/main"
COMMIT_SHA = "b" * 40
RUN_ID = "123456789"


def _evidence(tmp_path: Path) -> tuple[Path, Path]:
    tmp_path.mkdir(parents=True, exist_ok=True)
    sbom = tmp_path / "sbom.cdx.json"
    sbom.write_text(
        json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5", "components": []}),
        encoding="utf-8",
    )
    provenance = tmp_path / "provenance.json"
    provenance.write_text(
        json.dumps(
            {
                "buildType": "https://mobyproject.org/buildkit@v1",
                "builder": {"id": "https://github.com/jesser0103/AI-DevSecOps/actions/runs/1"},
                "materials": [{"uri": "pkg:github/jesser0103/AI-DevSecOps@main"}],
                "invocation": {
                    "configSource": {"uri": "https://github.com/jesser0103/AI-DevSecOps"}
                },
            }
        ),
        encoding="utf-8",
    )
    return sbom, provenance


def _receipt(tmp_path: Path) -> tuple[dict[str, Any], Path, Path]:
    sbom, provenance = _evidence(tmp_path)
    receipt = create_image_security_receipt(
        commit_sha=COMMIT_SHA,
        image_reference=IMAGE_REF,
        workflow_ref=WORKFLOW_REF,
        run_id=RUN_ID,
        sbom=sbom,
        provenance=provenance,
        created_at=datetime(2026, 12, 16, 12, 0, tzinfo=UTC),
    )
    return receipt, sbom, provenance


def test_image_receipt_records_image_and_evidence_digests(tmp_path: Path) -> None:
    receipt, sbom, provenance = _receipt(tmp_path)

    assert receipt["schema_version"] == "1.0"
    assert receipt["commit_sha"] == COMMIT_SHA
    assert receipt["image"]["reference"] == IMAGE_REF
    assert receipt["image"]["digest"] == IMAGE_REF.rsplit("@", 1)[1]
    assert receipt["image"]["platform"] == "linux/amd64"
    assert receipt["builder"]["workflow_ref"] == WORKFLOW_REF
    assert receipt["builder"]["run_id"] == RUN_ID
    assert receipt["evidence"]["sbom_format"] == "CycloneDX"
    assert receipt["decision"] == "APPROVE"
    assert receipt["created_at"] == "2026-12-16T12:00:00+00:00"
    assert receipt["receipt_digest"] == compute_image_receipt_digest(receipt)

    result = verify_image_security_receipt(
        receipt,
        sbom=sbom,
        provenance=provenance,
        expected_commit_sha=COMMIT_SHA,
        expected_image_reference=IMAGE_REF,
        expected_workflow_ref=WORKFLOW_REF,
    )
    assert result.valid, result.errors
    assert result.decision == "APPROVE"
    assert IMAGE_RECEIPT_PREDICATE_TYPE.startswith("https://ai-devsecops.dev/")


def test_image_receipt_detects_tampered_payload_and_evidence(tmp_path: Path) -> None:
    receipt, sbom, provenance = _receipt(tmp_path)

    tampered = dict(receipt)
    tampered["decision"] = "MANUAL_REVIEW"
    result = verify_image_security_receipt(tampered, sbom=sbom, provenance=provenance)
    assert not result.valid
    assert any("receipt_digest mismatch" in error for error in result.errors)

    changed = {**receipt, "receipt_digest": compute_image_receipt_digest(receipt)}
    sbom.write_text(
        json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [{"x": 1}]}),
        encoding="utf-8",
    )
    result = verify_image_security_receipt(changed, sbom=sbom, provenance=provenance)
    assert not result.valid
    assert any("Digest mismatch for evidence.sbom_digest" in error for error in result.errors)


def test_image_receipt_enforces_bindings(tmp_path: Path) -> None:
    receipt, sbom, provenance = _receipt(tmp_path)

    wrong_image = "ghcr.io/jesser0103/ai-devsecops@sha256:" + "c" * 64
    result = verify_image_security_receipt(
        receipt,
        sbom=sbom,
        provenance=provenance,
        expected_image_reference=wrong_image,
        expected_commit_sha="d" * 40,
        expected_workflow_ref=(
            "https://github.com/jesser0103/AI-DevSecOps/.github/workflows/ci.yml@refs/heads/feature"
        ),
    )
    assert not result.valid
    joined = " ".join(result.errors)
    assert "image.reference mismatch" in joined
    assert "commit_sha mismatch" in joined
    assert "builder.workflow_ref mismatch" in joined


@pytest.mark.parametrize(
    ("field", "value", "expected"),
    [
        ("image_reference", "ghcr.io/jesser0103/ai-devsecops:main", "digest-pinned"),
        (
            "workflow_ref",
            "https://github.com/attacker/repo/.github/workflows/ci.yml@refs/heads/main",
            "ci.yml workflow",
        ),
        ("run_id", "run-1", "numeric"),
        ("decision", "BLOCK", "decision must be one of"),
        ("platform", "linux/amd64/v2", "os/architecture"),
    ],
)
def test_image_receipt_rejects_invalid_inputs(
    tmp_path: Path, field: str, value: str, expected: str
) -> None:
    sbom, provenance = _evidence(tmp_path)
    kwargs: dict[str, Any] = {
        "commit_sha": COMMIT_SHA,
        "image_reference": IMAGE_REF,
        "workflow_ref": WORKFLOW_REF,
        "run_id": RUN_ID,
        "sbom": sbom,
        "provenance": provenance,
    }
    kwargs[field] = value
    with pytest.raises(ImageReceiptError, match=expected):
        create_image_security_receipt(**kwargs)


def test_image_receipt_rejects_invalid_evidence(tmp_path: Path) -> None:
    sbom, provenance = _evidence(tmp_path)
    sbom.write_text(json.dumps({"bomFormat": "SPDX"}), encoding="utf-8")
    with pytest.raises(ImageReceiptError, match="CycloneDX"):
        create_image_security_receipt(
            commit_sha=COMMIT_SHA,
            image_reference=IMAGE_REF,
            workflow_ref=WORKFLOW_REF,
            run_id=RUN_ID,
            sbom=sbom,
            provenance=provenance,
        )

    sbom, provenance = _evidence(tmp_path / "second")
    provenance.write_text(json.dumps({"buildType": "x"}), encoding="utf-8")
    with pytest.raises(ImageReceiptError, match="materials"):
        create_image_security_receipt(
            commit_sha=COMMIT_SHA,
            image_reference=IMAGE_REF,
            workflow_ref=WORKFLOW_REF,
            run_id=RUN_ID,
            sbom=sbom,
            provenance=provenance,
        )


def test_image_receipt_cli_round_trip(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    sbom, provenance = _evidence(tmp_path)
    output = tmp_path / "image-receipt.json"
    assert (
        main(
            [
                "create",
                "--commit-sha",
                COMMIT_SHA,
                "--image-ref",
                IMAGE_REF,
                "--workflow-ref",
                WORKFLOW_REF,
                "--run-id",
                RUN_ID,
                "--sbom",
                str(sbom),
                "--provenance",
                str(provenance),
                "--output",
                str(output),
            ]
        )
        == 0
    )
    assert (
        main(
            [
                "verify",
                "--receipt",
                str(output),
                "--sbom",
                str(sbom),
                "--provenance",
                str(provenance),
                "--commit-sha",
                COMMIT_SHA,
                "--image-ref",
                IMAGE_REF,
                "--workflow-ref",
                WORKFLOW_REF,
            ]
        )
        == 0
    )
    stdout = capsys.readouterr().out
    assert json.loads(stdout[stdout.index("{") :])["valid"] is True
    loaded = load_and_verify_image_receipt(output)
    assert loaded.valid


def test_image_receipt_wrapper_exposes_module(monkeypatch: pytest.MonkeyPatch) -> None:
    # Keep the compatibility wrapper importable without executing its CLI.
    assert callable(create_image_security_receipt)
    assert "security_py.receipts.image" in sys.modules
