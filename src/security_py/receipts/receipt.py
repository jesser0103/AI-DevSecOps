"""Digest-backed supply-chain security receipts and tamper verification."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import re
import subprocess
import sys
import tomllib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as package_version
from pathlib import Path
from typing import Any

from ..core.suppressions import (
    SuppressedFinding,
    Suppression,
    SuppressionValidationError,
    load_suppressions_from_file,
)

RECEIPT_SCHEMA_VERSION = "1.0"
ALLOWED_DECISIONS = frozenset({"APPROVE", "BLOCK", "MANUAL_REVIEW"})
_ALLOWING_OVERRIDE_DECISIONS = frozenset({"ALLOW", "APPROVED", "SUPPRESSED", "SUPPRESS_ALLOW"})
_BLOCKING_SEVERITIES = frozenset({"CRITICAL", "HIGH"})
_SHA256_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{7,64}$")
_PLACEHOLDER_TICKETS = frozenset({"none", "n/a", "na", "null", "nil", "tbd", "todo", "-", "--"})


class ReceiptVerificationError(ValueError):
    """Raised when a security receipt fails schema, digest, or tamper verification."""


@dataclass(frozen=True)
class ReceiptVerificationResult:
    """Structured result of verifying a supply-chain security receipt."""

    valid: bool
    errors: tuple[str, ...] = ()
    verified_artifacts: tuple[str, ...] = ()
    verified_reports: tuple[str, ...] = ()
    decision: str | None = None


def file_digest(path: Path) -> str:
    """Compute a prefixed SHA-256 hex digest for a file."""
    digest = hashlib.sha256()
    with path.open("rb") as source_file:
        for chunk in iter(lambda: source_file.read(1024 * 1024), b""):
            digest.update(chunk)
    return f"sha256:{digest.hexdigest()}"


def git_archive_digest(*paths: str, repo_root: Path | None = None) -> str:
    """Compute a deterministic SHA-256 digest of HEAD tree contents via git archive."""
    archive = subprocess.run(
        ["git", "archive", "--format=tar", "HEAD", *paths],
        cwd=repo_root,
        check=True,
        capture_output=True,
    )
    return f"sha256:{hashlib.sha256(archive.stdout).hexdigest()}"


def _resolve_project_version() -> str:
    candidates = [
        Path("pyproject.toml"),
        Path(__file__).resolve().parents[3] / "pyproject.toml",
    ]
    for candidate in candidates:
        if candidate.is_file():
            loaded = tomllib.loads(candidate.read_text(encoding="utf-8"))
            project = loaded.get("project")
            if isinstance(project, Mapping):
                version = project.get("version")
                if isinstance(version, str):
                    return version
    try:
        return package_version("security_py")
    except PackageNotFoundError:
        return "0.0.0"


def _parse_iso_timestamp(value: Any, field_name: str) -> datetime:
    if isinstance(value, bool) or not isinstance(value, str) or not value.strip():
        raise ReceiptVerificationError(f"{field_name} must be an ISO-8601 timestamp string")
    raw = value.strip()
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", raw):
        raw = f"{raw}T23:59:59.999999+00:00"
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError as exc:
        raise ReceiptVerificationError(f"{field_name} is not valid ISO-8601: {value!r}") from exc
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _require_non_empty_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ReceiptVerificationError(f"{field_name} must be a non-empty string")
    return value.strip()


def _normalize_raw_override(entry: Mapping[str, Any], index: int) -> dict[str, Any]:
    prefix = f"overrides[{index}]"
    identity = _require_non_empty_str(
        entry.get("identity") if "identity" in entry else entry.get("owner"),
        f"{prefix}.identity",
    )
    justification = _require_non_empty_str(
        entry.get("justification") if "justification" in entry else entry.get("reason"),
        f"{prefix}.justification",
    )
    ticket = _require_non_empty_str(
        entry.get("ticket") if "ticket" in entry else entry.get("reference"),
        f"{prefix}.ticket",
    )
    if ticket.lower() in _PLACEHOLDER_TICKETS:
        raise ReceiptVerificationError(f"{prefix}.ticket cannot be a placeholder value: {ticket!r}")
    expires_raw = entry.get("expires_at") if "expires_at" in entry else entry.get("expires")
    expires_at = _parse_iso_timestamp(expires_raw, f"{prefix}.expires_at")
    decision = _require_non_empty_str(entry.get("decision"), f"{prefix}.decision").upper()

    normalized: dict[str, Any] = {
        "type": _require_non_empty_str(entry.get("type", "override"), f"{prefix}.type"),
        "identity": identity,
        "justification": justification,
        "ticket": ticket,
        "expires_at": expires_at.isoformat(),
        "decision": decision,
    }
    for optional_key in ("rule_id", "file_pattern", "file"):
        optional_val = entry.get(optional_key)
        if isinstance(optional_val, str) and optional_val.strip():
            normalized[optional_key] = optional_val.strip()
    if isinstance(entry.get("line"), int) and not isinstance(entry.get("line"), bool):
        normalized["line"] = entry["line"]
    return normalized


def normalize_overrides(
    overrides: Sequence[Suppression | SuppressedFinding | Mapping[str, Any]],
    *,
    reference_time: datetime | None = None,
) -> list[dict[str, Any]]:
    """Convert suppressions, suppressed findings, or raw mappings into receipt override records."""
    eval_time = reference_time or datetime.now(UTC)
    if eval_time.tzinfo is None:
        eval_time = eval_time.replace(tzinfo=UTC)

    records: list[dict[str, Any]] = []
    for index, entry in enumerate(overrides):
        if isinstance(entry, SuppressedFinding):
            suppression = entry.suppression
            records.append(
                {
                    "type": "suppression",
                    "identity": suppression.owner,
                    "rule_id": suppression.rule_id,
                    "file_pattern": suppression.file_pattern,
                    "file": entry.violation.file,
                    "line": entry.violation.line,
                    "ticket": suppression.ticket,
                    "justification": suppression.reason,
                    "expires_at": suppression.expires_at.isoformat(),
                    "decision": "SUPPRESSED",
                }
            )
        elif isinstance(entry, Suppression):
            record: dict[str, Any] = {
                "type": "suppression",
                "identity": entry.owner,
                "rule_id": entry.rule_id,
                "file_pattern": entry.file_pattern,
                "ticket": entry.ticket,
                "justification": entry.reason,
                "expires_at": entry.expires_at.isoformat(),
                "decision": "SUPPRESS_ALLOW" if entry.is_active(now=eval_time) else "EXPIRED",
            }
            if entry.line is not None:
                record["line"] = entry.line
            records.append(record)
        elif isinstance(entry, Mapping):
            records.append(_normalize_raw_override(entry, index))
        else:
            raise ReceiptVerificationError(
                f"overrides[{index}] must be Suppression, SuppressedFinding, or Mapping"
            )
    return records


def _try_parse_sarif(path: Path) -> Mapping[str, Any] | None:
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    if isinstance(loaded, Mapping) and isinstance(loaded.get("runs"), list):
        return loaded
    return None


def _sarif_finding_counts(sarif_doc: Mapping[str, Any]) -> tuple[int, int]:
    """Return (blocking_count, non_blocking_count) from a SARIF 2.1.0 document."""
    blocking = 0
    non_blocking = 0
    runs = sarif_doc.get("runs")
    if not isinstance(runs, list):
        return 0, 0

    for run in runs:
        if not isinstance(run, Mapping):
            continue
        results = run.get("results")
        if not isinstance(results, list):
            continue
        for item in results:
            if not isinstance(item, Mapping):
                continue
            props = item.get("properties")
            severity = str(props.get("severity", "")).upper() if isinstance(props, Mapping) else ""
            level = str(item.get("level", "")).lower()
            if severity in _BLOCKING_SEVERITIES or level == "error":
                blocking += 1
            else:
                non_blocking += 1
    return blocking, non_blocking


def derive_decision_from_sarif(
    *sarif_paths: Path,
    require_valid_sarif: bool = False,
) -> str | None:
    """Derive APPROVE, MANUAL_REVIEW, or BLOCK from SARIF report files.

    Returns None when a report is not valid SARIF JSON and ``require_valid_sarif`` is False.
    """
    blocking_total = 0
    non_blocking_total = 0
    for path in sarif_paths:
        parsed = _try_parse_sarif(path)
        if parsed is None:
            if require_valid_sarif:
                raise ReceiptVerificationError(
                    f"Expected valid SARIF JSON with 'runs' list in '{path}'"
                )
            return None
        blocking, non_blocking = _sarif_finding_counts(parsed)
        blocking_total += blocking
        non_blocking_total += non_blocking

    if blocking_total > 0:
        return "BLOCK"
    if non_blocking_total > 0:
        return "MANUAL_REVIEW"
    return "APPROVE"


def compute_receipt_digest(receipt: Mapping[str, Any]) -> str:
    """Compute canonical SHA-256 digest over a receipt payload excluding ``receipt_digest``."""
    payload = {key: value for key, value in receipt.items() if key != "receipt_digest"}
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return f"sha256:{hashlib.sha256(canonical.encode('utf-8')).hexdigest()}"


def create_security_receipt(
    *,
    commit_sha: str,
    source_tree_digest: str,
    rule_bundle_digest: str,
    trivy_version: str,
    artifacts: list[Path],
    custom_sarif: Path,
    trivy_sarif: Path,
    sbom: Path,
    decision: str | None = None,
    overrides: Sequence[Suppression | SuppressedFinding | Mapping[str, Any]] = (),
    require_valid_sarif: bool = False,
) -> dict[str, Any]:
    """Create a digest-backed security receipt linking source, scans, SBOM, and artifacts."""
    if not artifacts:
        raise ValueError("At least one distribution artifact is required.")
    artifact_names = [artifact.name for artifact in artifacts]
    if len(set(artifact_names)) != len(artifact_names):
        raise ValueError("Distribution artifacts must have unique filenames.")

    created_at = datetime.now(UTC).isoformat(timespec="seconds")
    created_dt = _parse_iso_timestamp(created_at, "created_at")

    resolved_decision = decision
    if resolved_decision is None:
        derived = derive_decision_from_sarif(
            custom_sarif,
            trivy_sarif,
            require_valid_sarif=require_valid_sarif,
        )
        resolved_decision = derived if derived is not None else "APPROVE"
    else:
        resolved_decision = resolved_decision.strip().upper()
        if resolved_decision not in ALLOWED_DECISIONS:
            raise ValueError(
                f"decision must be one of {sorted(ALLOWED_DECISIONS)}, got {decision!r}"
            )

    normalized_overrides = normalize_overrides(overrides, reference_time=created_dt)
    project_version = _resolve_project_version()

    receipt: dict[str, Any] = {
        "schema_version": RECEIPT_SCHEMA_VERSION,
        "commit_sha": commit_sha,
        "source_tree_digest": source_tree_digest,
        "scanner": {
            "version": f"security_py {project_version}; Trivy {trivy_version}",
            "rule_bundle_digest": rule_bundle_digest,
        },
        "model": {
            "name": "not-invoked",
            "digest": None,
            "policy_version": None,
        },
        "reports": {
            "sarif_digest": file_digest(custom_sarif),
            "trivy_sarif_digest": file_digest(trivy_sarif),
            "sbom_digest": file_digest(sbom),
        },
        "artifacts": {
            artifact.name: file_digest(artifact)
            for artifact in sorted(artifacts, key=lambda item: item.name)
        },
        "decision": resolved_decision,
        "overrides": normalized_overrides,
        "created_at": created_at,
    }
    receipt["receipt_digest"] = compute_receipt_digest(receipt)
    return receipt


def _validate_sha256(value: Any, field_name: str, errors: list[str]) -> bool:
    if not isinstance(value, str) or not _SHA256_DIGEST_RE.match(value):
        errors.append(f"{field_name} must be a lowercase sha256:<64 hex> digest")
        return False
    return True


def _verify_schema_and_self_digest(receipt: Any, errors: list[str]) -> datetime | None:
    if not isinstance(receipt, Mapping):
        errors.append("Receipt must be a JSON object")
        return None

    if receipt.get("schema_version") != RECEIPT_SCHEMA_VERSION:
        errors.append(
            f"Unsupported schema_version {receipt.get('schema_version')!r}; "
            f"expected {RECEIPT_SCHEMA_VERSION!r}"
        )

    commit_sha = receipt.get("commit_sha")
    if not isinstance(commit_sha, str) or not _COMMIT_SHA_RE.match(commit_sha):
        errors.append("commit_sha must be a lowercase hex SHA string")

    _validate_sha256(receipt.get("source_tree_digest"), "source_tree_digest", errors)

    scanner = receipt.get("scanner")
    if not isinstance(scanner, Mapping):
        errors.append("scanner must be a mapping")
    else:
        if not isinstance(scanner.get("version"), str) or not scanner["version"].strip():
            errors.append("scanner.version must be a non-empty string")
        _validate_sha256(scanner.get("rule_bundle_digest"), "scanner.rule_bundle_digest", errors)

    model = receipt.get("model")
    if (
        not isinstance(model, Mapping)
        or not isinstance(model.get("name"), str)
        or not model["name"]
    ):
        errors.append("model.name must be a non-empty string")

    decision = receipt.get("decision")
    if not isinstance(decision, str) or decision not in ALLOWED_DECISIONS:
        errors.append(f"decision must be one of {sorted(ALLOWED_DECISIONS)}")

    created_dt: datetime | None = None
    try:
        created_dt = _parse_iso_timestamp(receipt.get("created_at"), "created_at")
    except ReceiptVerificationError as exc:
        errors.append(str(exc))

    raw_digest = receipt.get("receipt_digest")
    if _validate_sha256(raw_digest, "receipt_digest", errors):
        expected_digest = compute_receipt_digest(receipt)
        if not hmac.compare_digest(str(raw_digest), expected_digest):
            errors.append("receipt_digest mismatch: receipt payload has been modified")

    return created_dt


def _verify_overrides_section(
    receipt: Mapping[str, Any],
    created_dt: datetime | None,
    errors: list[str],
) -> None:
    overrides = receipt.get("overrides")
    if not isinstance(overrides, list):
        errors.append("overrides must be a list")
        return

    for index, raw_entry in enumerate(overrides):
        if not isinstance(raw_entry, Mapping):
            errors.append(f"overrides[{index}] must be a mapping")
            continue
        try:
            normalized = _normalize_raw_override(raw_entry, index)
        except ReceiptVerificationError as exc:
            errors.append(str(exc))
            continue

        if created_dt is not None and normalized["decision"] in _ALLOWING_OVERRIDE_DECISIONS:
            expires_dt = _parse_iso_timestamp(
                normalized["expires_at"], f"overrides[{index}].expires_at"
            )
            if expires_dt <= created_dt:
                errors.append(
                    f"overrides[{index}] was already expired at receipt creation timestamp"
                )


def _verify_reports_and_artifacts(
    receipt: Mapping[str, Any],
    *,
    artifacts: Sequence[Path],
    custom_sarif: Path | None,
    trivy_sarif: Path | None,
    sbom: Path | None,
    errors: list[str],
) -> tuple[list[str], list[str]]:
    verified_reports: list[str] = []
    verified_artifacts: list[str] = []

    reports = receipt.get("reports")
    if not isinstance(reports, Mapping):
        errors.append("reports must be a mapping")
    else:
        report_targets = (
            ("sarif_digest", custom_sarif),
            ("trivy_sarif_digest", trivy_sarif),
            ("sbom_digest", sbom),
        )
        for key, path in report_targets:
            expected = reports.get(key)
            ok_format = _validate_sha256(expected, f"reports.{key}", errors)
            if path is not None:
                if not path.is_file():
                    errors.append(f"Report file missing for reports.{key}: '{path}'")
                elif ok_format:
                    actual = file_digest(path)
                    if not hmac.compare_digest(actual, str(expected)):
                        errors.append(f"Digest mismatch for reports.{key} ('{path}')")
                    else:
                        verified_reports.append(key)

    sarif_inputs = [path for path in (custom_sarif, trivy_sarif) if path is not None]
    if sarif_inputs and all(path.is_file() for path in sarif_inputs):
        derived = derive_decision_from_sarif(*sarif_inputs, require_valid_sarif=False)
        recorded_decision = receipt.get("decision")
        if derived == "BLOCK" and recorded_decision != "BLOCK":
            errors.append(
                "Receipt decision must be 'BLOCK' because SARIF reports contain blocking findings"
            )
        elif (
            derived == "MANUAL_REVIEW"
            and recorded_decision == "APPROVE"
            and not receipt.get("overrides")
        ):
            errors.append(
                "Receipt decision 'APPROVE' contradicts findings requiring review without overrides"
            )

    recorded_artifacts = receipt.get("artifacts")
    if not isinstance(recorded_artifacts, Mapping) or not recorded_artifacts:
        errors.append("artifacts must be a non-empty mapping")
    else:
        for name, digest in recorded_artifacts.items():
            if not isinstance(name, str) or not name.strip():
                errors.append("Artifact name must be a non-empty string")
            _validate_sha256(digest, f"artifacts[{name!r}]", errors)

        if artifacts:
            provided_by_name = {path.name: path for path in artifacts}
            missing_names = sorted(set(recorded_artifacts) - set(provided_by_name))
            extra_names = sorted(set(provided_by_name) - set(recorded_artifacts))
            if missing_names:
                errors.append(f"Missing expected distribution artifacts: {missing_names}")
            if extra_names:
                errors.append(f"Unexpected unrecorded distribution artifacts: {extra_names}")

            for name, path in sorted(provided_by_name.items()):
                if name not in recorded_artifacts:
                    continue
                if not path.is_file():
                    errors.append(f"Artifact file does not exist: '{path}'")
                    continue
                expected_digest = str(recorded_artifacts[name])
                if not _SHA256_DIGEST_RE.match(expected_digest):
                    continue
                actual_digest = file_digest(path)
                if not hmac.compare_digest(actual_digest, expected_digest):
                    errors.append(f"Artifact digest mismatch for '{name}'")
                else:
                    verified_artifacts.append(name)

    return verified_reports, verified_artifacts


def verify_security_receipt(
    receipt: Any,
    *,
    artifacts: Sequence[Path] = (),
    custom_sarif: Path | None = None,
    trivy_sarif: Path | None = None,
    sbom: Path | None = None,
    expected_commit_sha: str | None = None,
    expected_source_tree_digest: str | None = None,
    expected_rule_bundle_digest: str | None = None,
    raise_on_error: bool = False,
) -> ReceiptVerificationResult:
    """Verify receipt structure, self-integrity digest, overrides, reports, and artifact hashes."""
    errors: list[str] = []
    created_dt = _verify_schema_and_self_digest(receipt, errors)

    verified_reports: list[str] = []
    verified_artifacts: list[str] = []
    decision: str | None = None

    if isinstance(receipt, Mapping):
        if isinstance(receipt.get("decision"), str):
            decision = receipt["decision"]

        if expected_commit_sha is not None and receipt.get("commit_sha") != expected_commit_sha:
            errors.append(
                f"commit_sha mismatch: expected {expected_commit_sha!r}, "
                f"got {receipt.get('commit_sha')!r}"
            )
        if (
            expected_source_tree_digest is not None
            and receipt.get("source_tree_digest") != expected_source_tree_digest
        ):
            errors.append("source_tree_digest mismatch")

        scanner = receipt.get("scanner")
        if (
            expected_rule_bundle_digest is not None
            and isinstance(scanner, Mapping)
            and scanner.get("rule_bundle_digest") != expected_rule_bundle_digest
        ):
            errors.append("scanner.rule_bundle_digest mismatch")

        _verify_overrides_section(receipt, created_dt, errors)
        verified_reports, verified_artifacts = _verify_reports_and_artifacts(
            receipt,
            artifacts=artifacts,
            custom_sarif=custom_sarif,
            trivy_sarif=trivy_sarif,
            sbom=sbom,
            errors=errors,
        )

    result = ReceiptVerificationResult(
        valid=not errors,
        errors=tuple(errors),
        verified_artifacts=tuple(verified_artifacts),
        verified_reports=tuple(verified_reports),
        decision=decision,
    )
    if raise_on_error and not result.valid:
        raise ReceiptVerificationError("; ".join(result.errors))
    return result


def load_and_verify_receipt(
    receipt_path: Path,
    *,
    artifacts: Sequence[Path] = (),
    custom_sarif: Path | None = None,
    trivy_sarif: Path | None = None,
    sbom: Path | None = None,
    expected_commit_sha: str | None = None,
    expected_source_tree_digest: str | None = None,
    expected_rule_bundle_digest: str | None = None,
    raise_on_error: bool = False,
) -> ReceiptVerificationResult:
    """Load a receipt JSON file from disk and run full verification."""
    try:
        payload = json.loads(receipt_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        result = ReceiptVerificationResult(
            valid=False,
            errors=(f"Unable to load receipt '{receipt_path}': {exc}",),
        )
        if raise_on_error:
            raise ReceiptVerificationError(result.errors[0]) from exc
        return result

    return verify_security_receipt(
        payload,
        artifacts=artifacts,
        custom_sarif=custom_sarif,
        trivy_sarif=trivy_sarif,
        sbom=sbom,
        expected_commit_sha=expected_commit_sha,
        expected_source_tree_digest=expected_source_tree_digest,
        expected_rule_bundle_digest=expected_rule_bundle_digest,
        raise_on_error=raise_on_error,
    )


def _create_from_args(args: argparse.Namespace) -> int:
    loaded_suppressions: tuple[Suppression, ...] = ()
    if args.suppressions:
        try:
            loaded_suppressions = load_suppressions_from_file(
                args.suppressions, strict=True
            ).suppressions
        except (OSError, SuppressionValidationError) as exc:
            print(f"Failed to load suppressions: {exc}", file=sys.stderr)
            return 1

    try:
        receipt = create_security_receipt(
            commit_sha=args.commit_sha,
            source_tree_digest=git_archive_digest(),
            rule_bundle_digest=git_archive_digest("src/security_py"),
            trivy_version=args.trivy_version,
            artifacts=args.artifact,
            custom_sarif=args.custom_sarif,
            trivy_sarif=args.trivy_sarif,
            sbom=args.sbom,
            decision=args.decision,
            overrides=loaded_suppressions,
            require_valid_sarif=args.strict_sarif,
        )
    except (OSError, subprocess.CalledProcessError, ValueError, ReceiptVerificationError) as exc:
        print(f"Failed to create security receipt: {exc}", file=sys.stderr)
        return 1

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(receipt, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    print(f"Security receipt written to {args.output} (decision={receipt['decision']})")
    return 0


def _verify_from_args(args: argparse.Namespace) -> int:
    result = load_and_verify_receipt(
        args.receipt,
        artifacts=args.artifact,
        custom_sarif=args.custom_sarif,
        trivy_sarif=args.trivy_sarif,
        sbom=args.sbom,
        expected_commit_sha=args.commit_sha,
    )
    print(
        json.dumps(
            {
                "valid": result.valid,
                "decision": result.decision,
                "verified_reports": list(result.verified_reports),
                "verified_artifacts": list(result.verified_artifacts),
                "errors": list(result.errors),
            },
            indent=2,
        )
    )
    return 0 if result.valid else 1


def _add_create_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--commit-sha", required=True)
    parser.add_argument("--trivy-version", required=True)
    parser.add_argument("--artifact", action="append", type=Path, required=True)
    parser.add_argument("--custom-sarif", required=True, type=Path)
    parser.add_argument("--trivy-sarif", required=True, type=Path)
    parser.add_argument("--sbom", required=True, type=Path)
    parser.add_argument("--suppressions", type=Path, default=None)
    parser.add_argument(
        "--decision",
        choices=sorted(ALLOWED_DECISIONS),
        default=None,
    )
    parser.add_argument("--strict-sarif", action="store_true")
    parser.add_argument("--output", required=True, type=Path)


def create_main(argv: list[str] | None = None) -> int:
    """CLI entrypoint compatible with scripts/create_security_receipt.py flags."""
    parser = argparse.ArgumentParser(description="Create a digest-backed security receipt.")
    _add_create_arguments(parser)
    args = parser.parse_args(argv)
    return _create_from_args(args)


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for `python -m security_py.receipts` (create | verify)."""
    parser = argparse.ArgumentParser(prog="security_py.receipts", description=__doc__)
    subparsers = parser.add_subparsers(dest="subcommand", required=True)

    create_parser = subparsers.add_parser("create", help="Generate a security receipt")
    _add_create_arguments(create_parser)

    verify_parser = subparsers.add_parser("verify", help="Verify a security receipt")
    verify_parser.add_argument("--receipt", required=True, type=Path)
    verify_parser.add_argument("--artifact", action="append", type=Path, default=[])
    verify_parser.add_argument("--custom-sarif", type=Path, default=None)
    verify_parser.add_argument("--trivy-sarif", type=Path, default=None)
    verify_parser.add_argument("--sbom", type=Path, default=None)
    verify_parser.add_argument("--commit-sha", default=None)

    args = parser.parse_args(argv)
    if args.subcommand == "create":
        return _create_from_args(args)
    return _verify_from_args(args)
