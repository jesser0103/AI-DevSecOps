"""Finding deduplication and time-bound finding suppressions.

Provides canonical rule mapping, flow-aware deduplication, and schema-validated
time-bound suppressions requiring owner, reason, expiry timestamp, and
ticket/reference metadata.
"""

from __future__ import annotations

import fnmatch
import json
import os
import posixpath
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime
from functools import lru_cache
from pathlib import Path
from typing import Any

from ..types.violations import SecurityViolation, SemanticViolation, Severity

__all__ = [
    "RejectedSuppression",
    "SuppressedFinding",
    "Suppression",
    "SuppressionLoadResult",
    "SuppressionOutcome",
    "SuppressionValidationError",
    "apply_suppressions",
    "deduplicate_violations",
    "load_suppressions_from_dicts",
    "load_suppressions_from_file",
    "normalize_artifact_path",
    "rule_id_for_violation",
]

_PATTERN_ID = re.compile(r"\b(?:LLM\d{2}|CMD|PY|SQL)-\d{3}\b")
_OPERATIONAL_RULE = re.compile(
    r"\b(BLOCKED_COMMAND|UNAUTHORIZED_COMMAND|BLOCKED_ARGUMENT|CONTEXTUALLY_BLOCKED)\b"
)
_ISO_DATE_ONLY = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_RULE_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")
_TICKET_PATTERN = re.compile(r"^[A-Za-z0-9#][A-Za-z0-9._:/#-]{1,}$")
_PLACEHOLDER_TICKETS = frozenset(
    {"none", "n/a", "na", "null", "nil", "tbd", "todo", "unknown", "-", "--"}
)
_BLANKET_FILE_PATTERNS = frozenset(
    {"", ".", "..", "/", "*", "**", "*/*", "**/*", "/*", "/**", "**/**"}
)
_SEVERITY_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
}


class SuppressionValidationError(ValueError):
    """Raised when a suppression entry is missing required fields or is invalid."""


def rule_id_for_violation(violation: SecurityViolation) -> str:
    """Return the canonical AIDSO rule identifier for a finding."""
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


def _normalize_posix(raw_path: str) -> str:
    """Normalize separators and dot segments into a clean POSIX-style path."""
    replaced = raw_path.strip().replace("\\", "/")
    if not replaced:
        return ""
    norm = posixpath.normpath(replaced)
    if norm.startswith("./") and len(norm) > 2:
        norm = norm[2:]
    return norm


def normalize_artifact_path(
    file_path: str,
    *,
    project_path: str | None = None,
) -> str:
    """Normalize a finding file path for deduplication and suppression matching."""
    norm = _normalize_posix(file_path)
    if not norm:
        return ""

    if project_path:
        raw_obj = Path(file_path)
        base_obj = Path(project_path)
        if raw_obj.is_absolute():
            try:
                rel = raw_obj.resolve(strict=False).relative_to(base_obj.resolve(strict=False))
                if rel != Path("."):
                    return _normalize_posix(rel.as_posix())
            except ValueError:
                pass
    return norm


def _candidate_artifact_paths(
    file_path: str,
    *,
    project_path: str | None = None,
) -> tuple[str, ...]:
    """Return candidate normalized paths (project-relative and full) for matching."""
    candidates: list[str] = []
    rel_or_norm = normalize_artifact_path(file_path, project_path=project_path)
    if rel_or_norm:
        candidates.append(rel_or_norm)

    raw_norm = normalize_artifact_path(file_path, project_path=None)
    if raw_norm and raw_norm not in candidates:
        candidates.append(raw_norm)

    if Path(file_path).is_absolute():
        resolved_norm = _normalize_posix(Path(file_path).resolve(strict=False).as_posix())
        if resolved_norm and resolved_norm not in candidates:
            candidates.append(resolved_norm)

    return tuple(candidates)


@lru_cache(maxsize=512)
def _glob_match(path: str, pattern: str) -> bool:
    """Match a POSIX path against a glob pattern with segment-aware * and **."""
    norm_path = path
    norm_pattern = pattern
    if (
        os.name == "nt"
        and len(norm_path) >= 2
        and len(norm_pattern) >= 2
        and norm_path[1] == ":"
        and norm_pattern[1] == ":"
    ):
        norm_path = norm_path.lower()
        norm_pattern = norm_pattern.lower()

    path_parts = [part for part in norm_path.split("/") if part]
    pat_parts = [part for part in norm_pattern.split("/") if part]
    memo: dict[tuple[int, int], bool] = {}

    def _match(pi: int, gi: int) -> bool:
        state = (pi, gi)
        cached = memo.get(state)
        if cached is not None:
            return cached

        if gi == len(pat_parts):
            result = pi == len(path_parts)
        elif pat_parts[gi] == "**":
            next_gi = gi
            while next_gi + 1 < len(pat_parts) and pat_parts[next_gi + 1] == "**":
                next_gi += 1
            result = _match(pi, next_gi + 1) or (pi < len(path_parts) and _match(pi + 1, next_gi))
        elif pi == len(path_parts):
            result = False
        else:
            result = fnmatch.fnmatchcase(path_parts[pi], pat_parts[gi]) and _match(pi + 1, gi + 1)

        memo[state] = result
        return result

    return _match(0, 0)


def _normalize_now(now: datetime | None) -> datetime:
    if now is None:
        return datetime.now(UTC)
    if now.tzinfo is None:
        return now.replace(tzinfo=UTC)
    return now.astimezone(UTC)


def _parse_expires_at(value: Any) -> datetime:
    """Parse an ISO-8601 date or datetime into a UTC-aware expiry timestamp."""
    if isinstance(value, bool) or value is None:
        raise SuppressionValidationError("Suppression 'expires_at' is required")

    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=UTC)
        return value.astimezone(UTC)

    if isinstance(value, date):
        return datetime(value.year, value.month, value.day, 23, 59, 59, 999999, tzinfo=UTC)

    if isinstance(value, str):
        raw = value.strip()
        if not raw:
            raise SuppressionValidationError("Suppression 'expires_at' cannot be blank")
        if _ISO_DATE_ONLY.match(raw):
            try:
                parsed_date = date.fromisoformat(raw)
            except ValueError as exc:
                raise SuppressionValidationError(
                    f"Suppression 'expires_at' is invalid: {value!r}"
                ) from exc
            return datetime(
                parsed_date.year,
                parsed_date.month,
                parsed_date.day,
                23,
                59,
                59,
                999999,
                tzinfo=UTC,
            )
        try:
            parsed_dt = datetime.fromisoformat(raw)
        except ValueError as exc:
            raise SuppressionValidationError(
                f"Suppression 'expires_at' must be ISO-8601 date/datetime, got {value!r}"
            ) from exc
        if parsed_dt.tzinfo is None:
            return parsed_dt.replace(tzinfo=UTC)
        return parsed_dt.astimezone(UTC)

    raise SuppressionValidationError(
        f"Suppression 'expires_at' must be an ISO-8601 string or datetime, got {type(value).__name__}"
    )


def _require_non_empty_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str):
        raise SuppressionValidationError(f"Suppression '{field_name}' must be a non-empty string")
    stripped = value.strip()
    if not stripped:
        raise SuppressionValidationError(f"Suppression '{field_name}' cannot be blank")
    return stripped


def _validate_rule_id(value: Any) -> str:
    rule_id = _require_non_empty_str(value, "rule_id")
    if "*" in rule_id or "?" in rule_id:
        raise SuppressionValidationError(
            f"Suppression 'rule_id' cannot contain wildcards: {rule_id!r}"
        )
    if not _RULE_ID_PATTERN.match(rule_id):
        raise SuppressionValidationError(
            f"Suppression 'rule_id' contains invalid characters: {rule_id!r}"
        )
    return rule_id


def _validate_file_pattern(value: Any) -> str:
    raw = _require_non_empty_str(value, "file_pattern")
    norm = _normalize_posix(raw)
    if norm in _BLANKET_FILE_PATTERNS or norm == ".." or norm.startswith("../"):
        raise SuppressionValidationError(
            f"Suppression 'file_pattern' is overly broad or invalid: {value!r}"
        )
    return norm


def _validate_ticket(value: Any) -> str:
    ticket = _require_non_empty_str(value, "ticket")
    if ticket.lower() in _PLACEHOLDER_TICKETS:
        raise SuppressionValidationError(
            f"Suppression 'ticket' cannot be a placeholder value: {ticket!r}"
        )
    if not _TICKET_PATTERN.match(ticket):
        raise SuppressionValidationError(
            f"Suppression 'ticket' must be a valid ticket or reference ID: {ticket!r}"
        )
    return ticket


def _validate_line(value: Any) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise SuppressionValidationError("Suppression 'line' must be a positive integer")
    if value < 1:
        raise SuppressionValidationError(f"Suppression 'line' must be >= 1, got {value}")
    return value


@dataclass(frozen=True)
class Suppression:
    """Time-bound finding suppression with mandatory audit metadata."""

    rule_id: str
    file_pattern: str
    owner: str
    reason: str
    expires_at: datetime
    ticket: str
    line: int | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "rule_id", _validate_rule_id(self.rule_id))
        object.__setattr__(self, "file_pattern", _validate_file_pattern(self.file_pattern))
        object.__setattr__(self, "owner", _require_non_empty_str(self.owner, "owner"))
        object.__setattr__(self, "reason", _require_non_empty_str(self.reason, "reason"))
        object.__setattr__(self, "expires_at", _parse_expires_at(self.expires_at))
        object.__setattr__(self, "ticket", _validate_ticket(self.ticket))
        object.__setattr__(self, "line", _validate_line(self.line))

    @classmethod
    def from_dict(cls, data: Any) -> Suppression:
        """Validate and build a Suppression from a mapping payload."""
        if not isinstance(data, Mapping):
            raise SuppressionValidationError(
                f"Suppression entry must be a mapping, got {type(data).__name__}"
            )

        ticket_val = data["ticket"] if "ticket" in data else data.get("reference")
        expires_val = data["expires_at"] if "expires_at" in data else data.get("expires")

        return cls(
            rule_id=data.get("rule_id"),  # type: ignore[arg-type]
            file_pattern=data.get("file_pattern"),  # type: ignore[arg-type]
            owner=data.get("owner"),  # type: ignore[arg-type]
            reason=data.get("reason"),  # type: ignore[arg-type]
            expires_at=expires_val,  # type: ignore[arg-type]
            ticket=ticket_val,  # type: ignore[arg-type]
            line=data.get("line"),
        )

    def is_active(self, *, now: datetime | None = None) -> bool:
        """Return True iff the suppression has not yet reached its expiry time."""
        return self.expires_at > _normalize_now(now)

    def matches(
        self,
        violation: SecurityViolation,
        *,
        project_path: str | None = None,
    ) -> bool:
        """Return True when rule, optional line, and file pattern match a finding."""
        if rule_id_for_violation(violation) != self.rule_id:
            return False
        if self.line is not None and violation.line != self.line:
            return False

        candidates = _candidate_artifact_paths(violation.file, project_path=project_path)
        pattern_candidates = [self.file_pattern]
        if project_path and Path(self.file_pattern).is_absolute():
            rel_pat = normalize_artifact_path(self.file_pattern, project_path=project_path)
            if rel_pat and rel_pat not in pattern_candidates:
                pattern_candidates.append(rel_pat)

        return any(
            _glob_match(candidate, pattern)
            for candidate in candidates
            for pattern in pattern_candidates
        )

    def to_dict(self) -> dict[str, Any]:
        """Serialize the suppression into a JSON-compatible dictionary."""
        payload: dict[str, Any] = {
            "rule_id": self.rule_id,
            "file_pattern": self.file_pattern,
            "owner": self.owner,
            "reason": self.reason,
            "expires_at": self.expires_at.isoformat(),
            "ticket": self.ticket,
        }
        if self.line is not None:
            payload["line"] = self.line
        return payload


@dataclass(frozen=True)
class SuppressedFinding:
    """Audit record pairing a suppressed violation with its active suppression."""

    violation: SecurityViolation
    suppression: Suppression

    def to_dict(self) -> dict[str, Any]:
        """Serialize the suppressed finding and its suppression metadata."""
        return {
            "rule_id": rule_id_for_violation(self.violation),
            "severity": self.violation.severity.value,
            "category": self.violation.category,
            "title": self.violation.title,
            "file": self.violation.file,
            "line": self.violation.line,
            "suppression": self.suppression.to_dict(),
        }


@dataclass(frozen=True)
class RejectedSuppression:
    """Record describing an invalid or incomplete suppression entry skipped in non-strict mode."""

    index: int
    raw: Any
    error: str


@dataclass(frozen=True)
class SuppressionLoadResult:
    """Loaded valid suppressions alongside any rejected entries."""

    suppressions: tuple[Suppression, ...]
    rejected: tuple[RejectedSuppression, ...] = ()


@dataclass(frozen=True)
class SuppressionOutcome:
    """Result of applying suppressions to a list of security violations."""

    active: list[SecurityViolation]
    suppressed: list[SuppressedFinding]
    expired: list[Suppression]


def _dedup_key(
    violation: SecurityViolation,
    *,
    project_path: str | None = None,
) -> tuple[Any, ...]:
    rule_id = rule_id_for_violation(violation)
    norm_file = normalize_artifact_path(violation.file, project_path=project_path)

    if isinstance(violation, SemanticViolation):
        sink_type = violation.sink_type
        if violation.taint_flow:
            sources = tuple((item.source_line, item.source_name) for item in violation.taint_flow)
            return ("TAINT", rule_id, norm_file, violation.line, sink_type, sources)
        return ("SEMANTIC", rule_id, norm_file, violation.line, sink_type, violation.title)

    return ("FINDING", rule_id, norm_file, violation.line, violation.title)


def deduplicate_violations[ViolationT: SecurityViolation](
    violations: Sequence[ViolationT],
    *,
    project_path: str | None = None,
) -> list[ViolationT]:
    """Collapse duplicate findings for the same rule, location, and taint source flow.

    Keeps first-seen ordering while retaining the highest-severity instance among duplicates.
    """
    deduped: list[ViolationT] = []
    index_by_key: dict[tuple[Any, ...], int] = {}

    for violation in violations:
        key = _dedup_key(violation, project_path=project_path)
        existing_idx = index_by_key.get(key)
        if existing_idx is None:
            index_by_key[key] = len(deduped)
            deduped.append(violation)
            continue

        existing = deduped[existing_idx]
        if _SEVERITY_RANK[violation.severity] > _SEVERITY_RANK[existing.severity]:
            deduped[existing_idx] = violation

    return deduped


def load_suppressions_from_dicts(
    entries: Sequence[Any],
    *,
    strict: bool = True,
) -> SuppressionLoadResult:
    """Parse suppression entries from mappings; raise on first invalid entry when strict."""
    if isinstance(entries, (str, bytes)) or not isinstance(entries, Sequence):
        raise SuppressionValidationError("Suppressions payload must be a sequence of entries")

    valid: list[Suppression] = []
    rejected: list[RejectedSuppression] = []
    for index, entry in enumerate(entries):
        try:
            valid.append(Suppression.from_dict(entry))
        except SuppressionValidationError as exc:
            if strict:
                raise
            rejected.append(RejectedSuppression(index=index, raw=entry, error=str(exc)))

    return SuppressionLoadResult(suppressions=tuple(valid), rejected=tuple(rejected))


def load_suppressions_from_file(
    path: Path | str,
    *,
    strict: bool = True,
) -> SuppressionLoadResult:
    """Load suppressions from a JSON file containing a list or {'suppressions': [...]}."""
    file_path = Path(path)
    raw_text = file_path.read_text(encoding="utf-8")
    try:
        payload = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise SuppressionValidationError(
            f"Invalid JSON in suppressions file '{file_path}': {exc}"
        ) from exc

    if isinstance(payload, list):
        entries = payload
    elif isinstance(payload, Mapping):
        if "suppressions" not in payload:
            raise SuppressionValidationError(
                f"Suppressions file '{file_path}' must contain a 'suppressions' list"
            )
        entries = payload["suppressions"]
    else:
        raise SuppressionValidationError(
            f"Suppressions file '{file_path}' must be a JSON object or list"
        )

    return load_suppressions_from_dicts(entries, strict=strict)


def apply_suppressions(
    violations: Sequence[SecurityViolation],
    suppressions: Sequence[Suppression],
    *,
    project_path: str | None = None,
    now: datetime | None = None,
) -> SuppressionOutcome:
    """Partition violations into active vs suppressed using only non-expired suppressions."""
    eval_time = _normalize_now(now)
    active_rules: list[Suppression] = []
    expired_rules: list[Suppression] = []
    for suppression in suppressions:
        if suppression.is_active(now=eval_time):
            active_rules.append(suppression)
        else:
            expired_rules.append(suppression)

    active_violations: list[SecurityViolation] = []
    suppressed_findings: list[SuppressedFinding] = []
    for violation in violations:
        matched = next(
            (rule for rule in active_rules if rule.matches(violation, project_path=project_path)),
            None,
        )
        if matched is not None:
            suppressed_findings.append(SuppressedFinding(violation=violation, suppression=matched))
        else:
            active_violations.append(violation)

    return SuppressionOutcome(
        active=active_violations,
        suppressed=suppressed_findings,
        expired=expired_rules,
    )
