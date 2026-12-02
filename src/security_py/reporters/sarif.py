"""SARIF 2.1.0 serialization for security validation results."""

from __future__ import annotations

import hashlib
import posixpath
import re
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING, Any
from urllib.parse import quote

from ..types.violations import SecurityViolation, Severity

if TYPE_CHECKING:
    from ..core.security_validator import EnhancedValidationResult


_SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_PATTERN_ID = re.compile(r"\b(?:LLM\d{2}|CMD|PY|SQL)-\d{3}\b")
_OPERATIONAL_RULE = re.compile(
    r"\b(BLOCKED_COMMAND|UNAUTHORIZED_COMMAND|BLOCKED_ARGUMENT|CONTEXTUALLY_BLOCKED)\b"
)


def _level_for_severity(severity: Severity) -> str:
    if severity in (Severity.CRITICAL, Severity.HIGH):
        return "error"
    if severity is Severity.MEDIUM:
        return "warning"
    return "note"


def _artifact_uri(file_path: str) -> str | None:
    if not file_path or file_path == "<string>":
        return None

    path = Path(file_path)
    if path.is_absolute():
        path = path.resolve()
        try:
            path = path.relative_to(Path.cwd().resolve())
        except ValueError:
            return path.as_uri()

    normalized_path = posixpath.normpath(path.as_posix().replace("\\", "/"))
    return quote(normalized_path, safe="/")


def _rule_id(violation: SecurityViolation) -> str:
    policy_id = getattr(violation, "policy_id", None)
    if isinstance(policy_id, str) and policy_id:
        return f"AIDSO-{policy_id}"

    pattern_match = _PATTERN_ID.search(violation.title)
    if pattern_match:
        return f"AIDSO-{pattern_match.group(0)}"

    if violation.category == "SEMANTIC_TAINT":
        suffix = "002" if violation.title == "Direct Sensitive Data Exposure" else "001"
        return f"AIDSO-TAINT-{suffix}"

    if violation.category == "OPERATIONAL":
        operational_match = _OPERATIONAL_RULE.search(violation.title)
        if operational_match:
            return f"AIDSO-OPS-{operational_match.group(1).replace('_', '-')}-001"

    category = re.sub(r"[^A-Z0-9]+", "-", violation.category.upper()).strip("-")
    return f"AIDSO-{category or 'SECURITY'}-001"


def _fingerprint(rule_id: str, artifact_uri: str | None, line: int) -> str:
    normalized_path = (
        PurePosixPath(artifact_uri).as_posix() if artifact_uri is not None else "<unknown>"
    )
    location = f"{rule_id}\0{normalized_path}\0{line}"
    return hashlib.sha256(location.encode("utf-8")).hexdigest()


def to_sarif(result: EnhancedValidationResult) -> dict[str, Any]:
    """Convert a validation result to a SARIF 2.1.0 document."""
    rules: dict[str, dict[str, Any]] = {}
    sarif_results: list[dict[str, Any]] = []

    for violation in result.violations:
        rule_id = _rule_id(violation)
        artifact_uri = _artifact_uri(violation.file)
        cwe_reference = violation.cwe_reference
        rule_properties: dict[str, Any] = {}
        if cwe_reference and re.fullmatch(r"CWE-\d+", cwe_reference, flags=re.IGNORECASE):
            rule_properties["tags"] = [f"external/cwe/{cwe_reference.lower()}"]

        rules.setdefault(
            rule_id,
            {
                "id": rule_id,
                "name": rule_id,
                "shortDescription": {"text": violation.title},
                "fullDescription": {"text": violation.description},
                "help": {"text": violation.recommendation},
                "defaultConfiguration": {"level": _level_for_severity(violation.severity)},
                **({"properties": rule_properties} if rule_properties else {}),
            },
        )

        sarif_result: dict[str, Any] = {
            "ruleId": rule_id,
            "level": _level_for_severity(violation.severity),
            "message": {
                "text": f"{violation.title}: {violation.description}",
            },
            "properties": {
                "violationId": violation.id,
                "severity": violation.severity.value,
                "remediation": violation.recommendation,
                "confidence": None,
                "confidenceStatus": "unavailable",
            },
            "partialFingerprints": {
                "primaryLocationLineHash": _fingerprint(rule_id, artifact_uri, violation.line),
            },
        }
        if cwe_reference and re.fullmatch(r"CWE-\d+", cwe_reference, flags=re.IGNORECASE):
            sarif_result["properties"]["cweReference"] = cwe_reference.upper()

        if artifact_uri is not None:
            physical_location: dict[str, Any] = {
                "artifactLocation": {"uri": artifact_uri},
            }
            region: dict[str, Any] = {}
            if violation.line > 0:
                region["startLine"] = violation.line
            if violation.code_snippet:
                region["snippet"] = {"text": violation.code_snippet}
            if region:
                physical_location["region"] = region
            sarif_result["locations"] = [
                {"physicalLocation": physical_location},
            ]

        sarif_results.append(sarif_result)

    return {
        "$schema": _SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "security_py",
                        "rules": [rules[rule_id] for rule_id in sorted(rules)],
                    },
                },
                "results": sarif_results,
            },
        ],
    }
