"""Run the existing scanner over a repository for a queued service job."""

from __future__ import annotations

import hashlib
import io
from contextlib import redirect_stdout
from dataclasses import dataclass
from fnmatch import fnmatch
from pathlib import Path
from typing import Any

from ..core.security_validator import EnhancedValidationResult, SecurityValidator, ValidatorConfig
from ..core.suppressions import rule_id_for_violation
from ..reporters.sarif import to_sarif
from ..types.violations import ScanContext, SecurityViolation, Severity
from .evidence import canonical_digest, derive_decision, severity_counts

EXCLUDED_DIRECTORIES = frozenset(
    {
        ".git",
        ".hg",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".venv",
        "__pycache__",
        "build",
        "dist",
        "node_modules",
        "venv",
    }
)


@dataclass(frozen=True)
class ScanOutcome:
    """Immutable result of scanning one repository checkout."""

    files_scanned: int
    findings: list[dict[str, Any]]
    sarif: dict[str, Any]
    source_tree_digest: str
    decision: str
    counts: dict[str, int]
    scan_duration_ms: float


def _iter_python_files(root: Path, max_file_bytes: int) -> list[Path]:
    files: list[Path] = []
    for path in root.rglob("*.py"):
        relative = path.relative_to(root)
        if any(part in EXCLUDED_DIRECTORIES for part in relative.parts):
            continue
        try:
            if path.stat().st_size > max_file_bytes:
                continue
        except OSError:
            continue
        files.append(path)
    return sorted(files, key=lambda item: item.relative_to(root).as_posix())


def _fingerprint(rule_id: str, file_path: str, line: int) -> str:
    return hashlib.sha256(f"{rule_id}\0{file_path}\0{line}".encode()).hexdigest()


def serialize_violation(violation: SecurityViolation) -> dict[str, Any]:
    """Convert a scanner violation into the service's stable finding shape."""
    rule_id = rule_id_for_violation(violation)
    file_path = violation.file.replace("\\", "/")
    return {
        "rule_id": rule_id,
        "severity": violation.severity.value,
        "category": violation.category,
        "title": violation.title,
        "message": violation.description,
        "file": file_path,
        "line": violation.line,
        "remediation": violation.recommendation,
        "fingerprint": _fingerprint(rule_id, file_path, violation.line),
        "status": "open",
    }


def _source_tree_digest(root: Path, files: list[Path]) -> str:
    tree = hashlib.sha256()
    for path in files:
        tree.update(path.relative_to(root).as_posix().encode("utf-8"))
        tree.update(b"\0")
        tree.update(hashlib.sha256(path.read_bytes()).digest())
        tree.update(b"\0")
    return f"sha256:{tree.hexdigest()}"


def scan_path(root: Path, *, max_file_bytes: int = 1_000_000) -> ScanOutcome:
    """Scan a checkout with the deterministic, semantic, and operational layers."""
    files = _iter_python_files(root, max_file_bytes)
    validator = SecurityValidator(
        ValidatorConfig(
            enable_ai_auditor=False,
            enable_persistence=False,
            exit_on_critical=False,
        )
    )

    violations: list[SecurityViolation] = []
    for path in files:
        relative = path.relative_to(root).as_posix()
        content = path.read_text(encoding="utf-8", errors="replace")
        context = ScanContext(
            project_path=str(root),
            phase="service",
            developer_id="security-service",
            modified_files=[relative],
        )
        with redirect_stdout(io.StringIO()):
            result = validator.validate_content(
                content,
                context,
                file_path=relative,
                exit_on_critical=False,
            )
        violations.extend(result.violations)

    findings = [serialize_violation(violation) for violation in violations]
    findings.sort(
        key=lambda item: (
            item["file"],
            item["line"],
            item["rule_id"],
            item["fingerprint"],
        )
    )

    combined = EnhancedValidationResult(
        passed=not findings,
        violations=violations,
        scan_duration_ms=0.0,
        can_proceed=not findings,
        requires_override=bool(findings),
    )
    sarif = to_sarif(combined)
    return ScanOutcome(
        files_scanned=len(files),
        findings=findings,
        sarif=sarif,
        source_tree_digest=_source_tree_digest(root, files),
        decision=derive_decision(findings),
        counts=severity_counts(findings),
        scan_duration_ms=0.0,
    )


def apply_overrides(
    findings: list[dict[str, Any]],
    overrides: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Mark findings covered by active overrides and return the applied ones."""
    applied: list[dict[str, Any]] = []
    for override in overrides:
        rule_id = str(override.get("rule_id", ""))
        pattern = str(override.get("file_pattern", "*")) or "*"
        matched = False
        for finding in findings:
            if finding["rule_id"] != rule_id:
                continue
            if not fnmatch(str(finding["file"]), pattern):
                continue
            finding["status"] = "suppressed"
            matched = True
        if matched:
            applied.append(dict(override))
    return findings, applied


def sarif_digest(sarif: dict[str, Any]) -> str:
    """Expose the canonical SARIF digest for callers that do not need evidence."""
    return canonical_digest(sarif)


def blocking_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Return unsuppressed HIGH/CRITICAL findings."""
    return [
        finding
        for finding in findings
        if finding.get("status") != "suppressed"
        and finding.get("severity") in {Severity.CRITICAL.value, Severity.HIGH.value}
    ]
