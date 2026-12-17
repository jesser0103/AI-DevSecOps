"""Digest-backed security receipts for published container images.

The package receipt in :mod:`security_py.receipts.receipt` binds source
reports and Python distributions. This module builds the equivalent predicate
for a published container image and binds it to the image digest, SBOM,
BuildKit provenance, and the trusted GitHub Actions workflow identity.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import re
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .receipt import file_digest

IMAGE_RECEIPT_SCHEMA_VERSION = "1.0"
IMAGE_RECEIPT_PREDICATE_TYPE = "https://ai-devsecops.dev/attestations/security-receipt/v1"
ALLOWED_IMAGE_DECISIONS = frozenset({"APPROVE"})

_SHA256_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_IMAGE_REFERENCE_RE = re.compile(r"^[^@\s]+@sha256:[0-9a-f]{64}$")
_COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{7,64}$")
_RUN_ID_RE = re.compile(r"^[0-9]+$")
_WORKFLOW_REF_RE = re.compile(
    r"^https://github\.com/jesser0103/AI-DevSecOps/"
    r"\.github/workflows/ci\.yml@refs/(heads|tags)/[A-Za-z0-9._/-]+$"
)
_PLATFORM_RE = re.compile(r"^[a-z0-9]+/[a-z0-9]+$")


class ImageReceiptError(ValueError):
    """Raised when an image security receipt cannot be created or verified."""


@dataclass(frozen=True)
class ImageReceiptVerificationResult:
    """Structured result of verifying a container image security receipt."""

    valid: bool
    errors: tuple[str, ...] = ()
    decision: str | None = None


def compute_image_receipt_digest(receipt: Mapping[str, Any]) -> str:
    """Compute the canonical SHA-256 digest of an image receipt without its digest."""
    payload = {key: value for key, value in receipt.items() if key != "receipt_digest"}
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return f"sha256:{hashlib.sha256(canonical.encode('utf-8')).hexdigest()}"


def _require_match(value: Any, pattern: re.Pattern[str], field_name: str, message: str) -> str:
    if not isinstance(value, str) or not pattern.match(value):
        raise ImageReceiptError(f"{field_name} {message}")
    return value


def _parse_sbom(path: Path) -> None:
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ImageReceiptError(f"Cannot read CycloneDX SBOM '{path}': {exc}") from exc
    if not isinstance(loaded, Mapping) or loaded.get("bomFormat") != "CycloneDX":
        raise ImageReceiptError(f"SBOM '{path}' must be a CycloneDX JSON document")


def _parse_build_provenance(path: Path) -> None:
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ImageReceiptError(f"Cannot read build provenance '{path}': {exc}") from exc
    if not isinstance(loaded, Mapping):
        raise ImageReceiptError(f"Build provenance '{path}' must be a JSON object")
    if not isinstance(loaded.get("buildType"), str) or not loaded["buildType"].strip():
        raise ImageReceiptError(f"Build provenance '{path}' must record buildType")
    materials = loaded.get("materials")
    if not isinstance(materials, list) or not materials:
        raise ImageReceiptError(f"Build provenance '{path}' must record source materials")
    invocation = loaded.get("invocation")
    if not isinstance(invocation, Mapping) or not isinstance(
        invocation.get("configSource"), Mapping
    ):
        raise ImageReceiptError(f"Build provenance '{path}' must record invocation.configSource")


def create_image_security_receipt(
    *,
    commit_sha: str,
    image_reference: str,
    workflow_ref: str,
    run_id: str,
    sbom: Path,
    provenance: Path,
    platform: str = "linux/amd64",
    trivy_version: str = "0.70.0",
    decision: str = "APPROVE",
    created_at: datetime | None = None,
) -> dict[str, Any]:
    """Create a digest-backed security receipt for a published container image."""
    commit = _require_match(
        commit_sha, _COMMIT_SHA_RE, "commit_sha", "must be a lowercase hex commit SHA"
    )
    image = _require_match(
        image_reference,
        _IMAGE_REFERENCE_RE,
        "image_reference",
        "must be a digest-pinned image reference",
    )
    image_digest = image.rsplit("@", 1)[1]
    workflow = _require_match(
        workflow_ref,
        _WORKFLOW_REF_RE,
        "workflow_ref",
        "must be the ci.yml workflow in jesser0103/AI-DevSecOps",
    )
    run = _require_match(run_id, _RUN_ID_RE, "run_id", "must be a numeric GitHub Actions run ID")
    normalized_platform = _require_match(
        platform, _PLATFORM_RE, "platform", "must look like os/architecture"
    )
    normalized_decision = decision.strip().upper()
    if normalized_decision not in ALLOWED_IMAGE_DECISIONS:
        raise ImageReceiptError(
            f"decision must be one of {sorted(ALLOWED_IMAGE_DECISIONS)}, got {decision!r}"
        )
    if not trivy_version.strip():
        raise ImageReceiptError("trivy_version must not be blank")

    _parse_sbom(sbom)
    _parse_build_provenance(provenance)
    timestamp = (created_at or datetime.now(UTC)).astimezone(UTC)

    receipt: dict[str, Any] = {
        "schema_version": IMAGE_RECEIPT_SCHEMA_VERSION,
        "commit_sha": commit,
        "image": {
            "reference": image,
            "digest": image_digest,
            "platform": normalized_platform,
        },
        "builder": {
            "workflow_ref": workflow,
            "run_id": run,
        },
        "evidence": {
            "sbom_format": "CycloneDX",
            "sbom_digest": file_digest(sbom),
            "provenance_digest": file_digest(provenance),
            "trivy_version": trivy_version.strip(),
        },
        "decision": normalized_decision,
        "created_at": timestamp.isoformat(timespec="seconds"),
    }
    receipt["receipt_digest"] = compute_image_receipt_digest(receipt)
    return receipt


def _validate_digest(value: Any, field_name: str, errors: list[str]) -> bool:
    if not isinstance(value, str) or not _SHA256_DIGEST_RE.match(value):
        errors.append(f"{field_name} must be a lowercase sha256:<64 hex> digest")
        return False
    return True


def verify_image_security_receipt(
    receipt: Any,
    *,
    sbom: Path | None = None,
    provenance: Path | None = None,
    expected_commit_sha: str | None = None,
    expected_image_reference: str | None = None,
    expected_workflow_ref: str | None = None,
) -> ImageReceiptVerificationResult:
    """Verify an image receipt's schema, self-digest, evidence digests, and bindings."""
    errors: list[str] = []
    decision: str | None = None
    if not isinstance(receipt, Mapping):
        return ImageReceiptVerificationResult(
            valid=False, errors=("Receipt must be a JSON object",)
        )

    if receipt.get("schema_version") != IMAGE_RECEIPT_SCHEMA_VERSION:
        errors.append(
            f"Unsupported schema_version {receipt.get('schema_version')!r}; "
            f"expected {IMAGE_RECEIPT_SCHEMA_VERSION!r}"
        )

    commit_sha = receipt.get("commit_sha")
    if not isinstance(commit_sha, str) or not _COMMIT_SHA_RE.match(commit_sha):
        errors.append("commit_sha must be a lowercase hex SHA string")
    elif expected_commit_sha is not None and commit_sha != expected_commit_sha:
        errors.append(f"commit_sha mismatch: expected {expected_commit_sha!r}, got {commit_sha!r}")

    image = receipt.get("image")
    if not isinstance(image, Mapping):
        errors.append("image must be a mapping")
    else:
        reference = image.get("reference")
        digest = image.get("digest")
        if not isinstance(reference, str) or not _IMAGE_REFERENCE_RE.match(reference):
            errors.append("image.reference must be a digest-pinned image reference")
        elif expected_image_reference is not None and reference != expected_image_reference:
            errors.append(
                f"image.reference mismatch: expected {expected_image_reference!r}, "
                f"got {reference!r}"
            )
        if (
            _validate_digest(digest, "image.digest", errors)
            and isinstance(reference, str)
            and not reference.endswith(f"@{digest}")
        ):
            errors.append("image.digest must match the digest in image.reference")
        platform = image.get("platform")
        if not isinstance(platform, str) or not _PLATFORM_RE.match(platform):
            errors.append("image.platform must look like os/architecture")

    builder = receipt.get("builder")
    if not isinstance(builder, Mapping):
        errors.append("builder must be a mapping")
    else:
        workflow_ref = builder.get("workflow_ref")
        if not isinstance(workflow_ref, str) or not _WORKFLOW_REF_RE.match(workflow_ref):
            errors.append(
                "builder.workflow_ref must be the ci.yml workflow in jesser0103/AI-DevSecOps"
            )
        elif expected_workflow_ref is not None and workflow_ref != expected_workflow_ref:
            errors.append(
                f"builder.workflow_ref mismatch: expected {expected_workflow_ref!r}, "
                f"got {workflow_ref!r}"
            )
        run_id = builder.get("run_id")
        if not isinstance(run_id, str) or not _RUN_ID_RE.match(run_id):
            errors.append("builder.run_id must be a numeric GitHub Actions run ID")

    evidence = receipt.get("evidence")
    if not isinstance(evidence, Mapping):
        errors.append("evidence must be a mapping")
    else:
        if evidence.get("sbom_format") != "CycloneDX":
            errors.append("evidence.sbom_format must be CycloneDX")
        if evidence.get("trivy_version") not in (None, "") and not isinstance(
            evidence.get("trivy_version"), str
        ):
            errors.append("evidence.trivy_version must be a string")
        for key, path in (("sbom_digest", sbom), ("provenance_digest", provenance)):
            expected = evidence.get(key)
            ok_format = _validate_digest(expected, f"evidence.{key}", errors)
            if path is not None:
                if not path.is_file():
                    errors.append(f"Evidence file missing for evidence.{key}: '{path}'")
                elif ok_format and not hmac.compare_digest(file_digest(path), str(expected)):
                    errors.append(f"Digest mismatch for evidence.{key} ('{path}')")

    raw_decision = receipt.get("decision")
    if isinstance(raw_decision, str):
        decision = raw_decision
    if raw_decision not in ALLOWED_IMAGE_DECISIONS:
        errors.append(f"decision must be one of {sorted(ALLOWED_IMAGE_DECISIONS)}")

    created_at = receipt.get("created_at")
    if not isinstance(created_at, str):
        errors.append("created_at must be an ISO-8601 timestamp string")
    else:
        try:
            parsed = datetime.fromisoformat(created_at)
        except ValueError:
            errors.append("created_at must be an ISO-8601 timestamp string")
        else:
            if parsed.tzinfo is None:
                errors.append("created_at must include a timezone offset")

    raw_digest = receipt.get("receipt_digest")
    if _validate_digest(raw_digest, "receipt_digest", errors):
        expected_digest = compute_image_receipt_digest(receipt)
        if not hmac.compare_digest(str(raw_digest), expected_digest):
            errors.append("receipt_digest mismatch: receipt payload has been modified")

    return ImageReceiptVerificationResult(
        valid=not errors,
        errors=tuple(errors),
        decision=decision,
    )


def load_and_verify_image_receipt(
    receipt_path: Path,
    **kwargs: Any,
) -> ImageReceiptVerificationResult:
    """Load an image receipt JSON file from disk and verify it."""
    try:
        loaded = json.loads(receipt_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return ImageReceiptVerificationResult(
            valid=False,
            errors=(f"Unable to load image receipt '{receipt_path}': {exc}",),
        )
    return verify_image_security_receipt(loaded, **kwargs)


def _create_from_args(args: argparse.Namespace) -> int:
    try:
        receipt = create_image_security_receipt(
            commit_sha=args.commit_sha,
            image_reference=args.image_ref,
            workflow_ref=args.workflow_ref,
            run_id=args.run_id,
            sbom=args.sbom,
            provenance=args.provenance,
            platform=args.platform,
            trivy_version=args.trivy_version,
            decision=args.decision,
        )
    except (OSError, ImageReceiptError) as exc:
        print(f"Failed to create image security receipt: {exc}", file=sys.stderr)
        return 1

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"Image security receipt written to {args.output} (decision={receipt['decision']})")
    return 0


def _verify_from_args(args: argparse.Namespace) -> int:
    result = load_and_verify_image_receipt(
        args.receipt,
        sbom=args.sbom,
        provenance=args.provenance,
        expected_commit_sha=args.commit_sha,
        expected_image_reference=args.image_ref,
        expected_workflow_ref=args.workflow_ref,
    )
    print(
        json.dumps(
            {
                "valid": result.valid,
                "decision": result.decision,
                "errors": list(result.errors),
            },
            indent=2,
        )
    )
    return 0 if result.valid else 1


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for creating and verifying container image security receipts."""
    parser = argparse.ArgumentParser(prog="security_py.receipts.image", description=__doc__)
    subparsers = parser.add_subparsers(dest="subcommand", required=True)

    create_parser = subparsers.add_parser("create", help="Create an image security receipt")
    create_parser.add_argument("--commit-sha", required=True)
    create_parser.add_argument("--image-ref", required=True)
    create_parser.add_argument("--workflow-ref", required=True)
    create_parser.add_argument("--run-id", required=True)
    create_parser.add_argument("--sbom", required=True, type=Path)
    create_parser.add_argument("--provenance", required=True, type=Path)
    create_parser.add_argument("--platform", default="linux/amd64")
    create_parser.add_argument("--trivy-version", default="0.70.0")
    create_parser.add_argument(
        "--decision", choices=sorted(ALLOWED_IMAGE_DECISIONS), default="APPROVE"
    )
    create_parser.add_argument("--output", required=True, type=Path)

    verify_parser = subparsers.add_parser("verify", help="Verify an image security receipt")
    verify_parser.add_argument("--receipt", required=True, type=Path)
    verify_parser.add_argument("--sbom", type=Path, default=None)
    verify_parser.add_argument("--provenance", type=Path, default=None)
    verify_parser.add_argument("--commit-sha", default=None)
    verify_parser.add_argument("--image-ref", default=None)
    verify_parser.add_argument("--workflow-ref", default=None)

    args = parser.parse_args(argv)
    if args.subcommand == "create":
        return _create_from_args(args)
    return _verify_from_args(args)


if __name__ == "__main__":
    raise SystemExit(main())
