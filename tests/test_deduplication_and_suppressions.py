"""Regression tests for finding deduplication and time-bound suppressions."""

from __future__ import annotations

import json
import sys
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import pytest

from security_py.core import security_validator
from security_py.core.security_validator import SecurityValidator, ValidatorConfig
from security_py.core.suppressions import (
    Suppression,
    SuppressionValidationError,
    apply_suppressions,
    deduplicate_violations,
    load_suppressions_from_dicts,
    load_suppressions_from_file,
)
from security_py.core.taint_visitor import TaintVisitor
from security_py.reporters.sarif import to_sarif
from security_py.types.violations import (
    DataSinkType,
    DataSourceType,
    ScanContext,
    SecurityViolation,
    SemanticViolation,
    Severity,
    TaintedData,
)


def _context(project_path: str = ".") -> ScanContext:
    return ScanContext(
        project_path=project_path,
        phase="TEST",
        developer_id="pytest",
    )


def _sample_taint_violation(
    *,
    file: str = "src/app.py",
    line: int = 10,
    source_line: int = 3,
    source_name: str = "api_key",
    variable: str = "api_key",
    severity: Severity = Severity.CRITICAL,
) -> SemanticViolation:
    return SemanticViolation(
        severity=severity,
        category="SEMANTIC_TAINT",
        title="Tainted Data Flow Detected",
        description="Sensitive data from hardcoded flows to console sink",
        file=file,
        line=line,
        code_snippet="print(api_key)",
        recommendation="Remove sensitive data from print() statements or mask the value",
        cwe_reference="CWE-200",
        taint_flow=(
            TaintedData(
                source_type=DataSourceType.HARDCODED,
                source_name=source_name,
                source_line=source_line,
                variable=variable,
                taint_path=(source_name, f"→ {variable}"),
                severity=severity,
                data_type="SECRET",
            ),
        ),
        sink_type=DataSinkType.CONSOLE,
        sink_line=line,
    )


def _sample_cmd_violation(
    *,
    file: str = "src/runner.py",
    line: int = 8,
    severity: Severity = Severity.CRITICAL,
) -> SecurityViolation:
    return SecurityViolation(
        severity=severity,
        category="COMMAND_INJECTION",
        title="COMMAND_INJECTION: CMD-002",
        description="subprocess with shell=True",
        file=file,
        line=line,
        code_snippet="subprocess.run(cmd, shell=True)",
        recommendation="Use shell=False with an argument list.",
        cwe_reference="CWE-78",
    )


# =============================================================================
# FINDING DEDUPLICATION TESTS
# =============================================================================


def test_taint_visitor_deduplicates_aliased_arguments_for_same_source_to_sink_flow() -> None:
    source = """\
api_key = "SyntheticSecretDedupMultiArg123"
first_alias = api_key
second_alias = api_key
print(first_alias, second_alias)
"""
    findings = TaintVisitor().analyze(source, _context(), "dedup_multi_arg.py")

    assert len(findings) == 1
    assert findings[0].line == 4
    assert findings[0].severity is Severity.CRITICAL


def test_taint_visitor_deduplicates_fstring_repeating_same_source_flow() -> None:
    source = """\
api_key = "SyntheticSecretDedupFstring123"
copy_one = api_key
copy_two = copy_one
print(f"{copy_one}:{copy_two}")
"""
    findings = TaintVisitor().analyze(source, _context(), "dedup_fstring.py")

    assert len(findings) == 1
    assert findings[0].line == 4


def test_taint_visitor_keeps_distinct_sources_reaching_same_sink_line() -> None:
    source = """\
first_secret = "SyntheticSecretDistinctOne123"
second_secret = "SyntheticSecretDistinctTwo123"
print(first_secret, second_secret)
"""
    findings = TaintVisitor().analyze(source, _context(), "distinct_sources.py")

    assert len(findings) == 2
    assert {finding.taint_flow[0].source_name for finding in findings if finding.taint_flow} == {
        "first_secret",
        "second_secret",
    }


def test_deduplicate_violations_keeps_highest_severity_for_same_flow_and_rule() -> None:
    low_dup = _sample_taint_violation(
        file="src/../src/app.py",
        variable="alias_one",
        severity=Severity.HIGH,
    )
    high_dup = _sample_taint_violation(
        file="src\\app.py",
        variable="alias_two",
        severity=Severity.CRITICAL,
    )
    distinct_cmd = _sample_cmd_violation()

    deduped = deduplicate_violations([low_dup, distinct_cmd, high_dup])

    assert len(deduped) == 2
    assert deduped[0].severity is Severity.CRITICAL
    assert deduped[1] == distinct_cmd


# =============================================================================
# SUPPRESSION VALIDATION TESTS (INVALID, INCOMPLETE, EXPIRED, VALID)
# =============================================================================


@pytest.mark.parametrize(
    "payload",
    [
        # Missing owner
        {
            "rule_id": "AIDSO-TAINT-001",
            "file_pattern": "src/app.py",
            "reason": "Legacy path scheduled for removal",
            "expires_at": "2027-06-01",
            "ticket": "SEC-101",
        },
        # Blank owner
        {
            "rule_id": "AIDSO-TAINT-001",
            "file_pattern": "src/app.py",
            "owner": "   ",
            "reason": "Legacy path scheduled for removal",
            "expires_at": "2027-06-01",
            "ticket": "SEC-101",
        },
        # Missing reason
        {
            "rule_id": "AIDSO-TAINT-001",
            "file_pattern": "src/app.py",
            "owner": "sec-team@example.com",
            "expires_at": "2027-06-01",
            "ticket": "SEC-101",
        },
        # Blank reason
        {
            "rule_id": "AIDSO-TAINT-001",
            "file_pattern": "src/app.py",
            "owner": "sec-team@example.com",
            "reason": "",
            "expires_at": "2027-06-01",
            "ticket": "SEC-101",
        },
        # Missing expiry date
        {
            "rule_id": "AIDSO-TAINT-001",
            "file_pattern": "src/app.py",
            "owner": "sec-team@example.com",
            "reason": "Legacy path scheduled for removal",
            "ticket": "SEC-101",
        },
        # Missing ticket/reference
        {
            "rule_id": "AIDSO-TAINT-001",
            "file_pattern": "src/app.py",
            "owner": "sec-team@example.com",
            "reason": "Legacy path scheduled for removal",
            "expires_at": "2027-06-01",
        },
        # Missing rule_id
        {
            "file_pattern": "src/app.py",
            "owner": "sec-team@example.com",
            "reason": "Legacy path scheduled for removal",
            "expires_at": "2027-06-01",
            "ticket": "SEC-101",
        },
        # Missing file_pattern
        {
            "rule_id": "AIDSO-TAINT-001",
            "owner": "sec-team@example.com",
            "reason": "Legacy path scheduled for removal",
            "expires_at": "2027-06-01",
            "ticket": "SEC-101",
        },
    ],
)
def test_incomplete_suppression_raises_validation_error(payload: dict[str, object]) -> None:
    with pytest.raises(SuppressionValidationError):
        Suppression.from_dict(payload)


@pytest.mark.parametrize(
    "payload",
    [
        # Unparseable expiry
        {
            "rule_id": "AIDSO-TAINT-001",
            "file_pattern": "src/app.py",
            "owner": "sec-team@example.com",
            "reason": "Temporary acceptance",
            "expires_at": "never",
            "ticket": "SEC-101",
        },
        # Placeholder ticket
        {
            "rule_id": "AIDSO-TAINT-001",
            "file_pattern": "src/app.py",
            "owner": "sec-team@example.com",
            "reason": "Temporary acceptance",
            "expires_at": "2027-06-01",
            "ticket": "N/A",
        },
        # Placeholder TBD ticket
        {
            "rule_id": "AIDSO-TAINT-001",
            "file_pattern": "src/app.py",
            "owner": "sec-team@example.com",
            "reason": "Temporary acceptance",
            "expires_at": "2027-06-01",
            "ticket": "TBD",
        },
        # Wildcard rule_id
        {
            "rule_id": "*",
            "file_pattern": "src/app.py",
            "owner": "sec-team@example.com",
            "reason": "Temporary acceptance",
            "expires_at": "2027-06-01",
            "ticket": "SEC-101",
        },
        # Partial wildcard rule_id
        {
            "rule_id": "AIDSO-*",
            "file_pattern": "src/app.py",
            "owner": "sec-team@example.com",
            "reason": "Temporary acceptance",
            "expires_at": "2027-06-01",
            "ticket": "SEC-101",
        },
        # Repo-wide catch-all file_pattern
        {
            "rule_id": "AIDSO-TAINT-001",
            "file_pattern": "**/*",
            "owner": "sec-team@example.com",
            "reason": "Temporary acceptance",
            "expires_at": "2027-06-01",
            "ticket": "SEC-101",
        },
        # Invalid line number
        {
            "rule_id": "AIDSO-TAINT-001",
            "file_pattern": "src/app.py",
            "line": 0,
            "owner": "sec-team@example.com",
            "reason": "Temporary acceptance",
            "expires_at": "2027-06-01",
            "ticket": "SEC-101",
        },
        # Boolean line number
        {
            "rule_id": "AIDSO-TAINT-001",
            "file_pattern": "src/app.py",
            "line": True,
            "owner": "sec-team@example.com",
            "reason": "Temporary acceptance",
            "expires_at": "2027-06-01",
            "ticket": "SEC-101",
        },
    ],
)
def test_invalid_suppression_raises_validation_error(payload: dict[str, object]) -> None:
    with pytest.raises(SuppressionValidationError):
        Suppression.from_dict(payload)


def test_non_strict_loader_rejects_invalid_and_incomplete_entries_without_suppressing() -> None:
    violation = _sample_taint_violation(file="src/app.py", line=10)
    load_result = load_suppressions_from_dicts(
        [
            "not-a-dict",
            {
                "rule_id": "AIDSO-TAINT-001",
                "file_pattern": "src/app.py",
                "owner": "sec-team",
                "reason": "Missing ticket",
                "expires_at": "2027-06-01",
            },
            {
                "rule_id": "*",
                "file_pattern": "src/app.py",
                "owner": "sec-team",
                "reason": "Blanket rule",
                "expires_at": "2027-06-01",
                "ticket": "SEC-200",
            },
        ],
        strict=False,
    )

    assert load_result.suppressions == ()
    assert len(load_result.rejected) == 3

    outcome = apply_suppressions([violation], load_result.suppressions)
    assert outcome.active == [violation]
    assert outcome.suppressed == []


def test_expired_suppression_does_not_suppress_finding_and_is_recorded() -> None:
    now = datetime(2026, 12, 7, 12, 0, tzinfo=UTC)
    expired = Suppression(
        rule_id="AIDSO-TAINT-001",
        file_pattern="src/app.py",
        line=10,
        owner="sec-team@example.com",
        reason="Legacy exception expired",
        expires_at=now - timedelta(seconds=1),
        ticket="SEC-301",
    )
    at_boundary = Suppression(
        rule_id="AIDSO-TAINT-001",
        file_pattern="src/app.py",
        line=10,
        owner="sec-team@example.com",
        reason="Expires right at evaluation timestamp",
        expires_at=now,
        ticket="SEC-302",
    )
    violation = _sample_taint_violation(file="src/app.py", line=10)

    outcome_past = apply_suppressions([violation], [expired], now=now)
    assert outcome_past.active == [violation]
    assert outcome_past.suppressed == []
    assert outcome_past.expired == [expired]

    outcome_boundary = apply_suppressions([violation], [at_boundary], now=now)
    assert outcome_boundary.active == [violation]
    assert outcome_boundary.suppressed == []
    assert outcome_boundary.expired == [at_boundary]


def test_valid_suppression_suppresses_matching_finding_and_preserves_unmatched() -> None:
    now = datetime(2026, 12, 7, 12, 0, tzinfo=UTC)
    suppression = Suppression.from_dict(
        {
            "rule_id": "AIDSO-TAINT-001",
            "file_pattern": "src/legacy/*.py",
            "line": 10,
            "owner": "platform-sec",
            "reason": "Synthetic test key output pending logging cleanup",
            "expires_at": date(2027, 1, 15).isoformat(),
            "ticket": "SEC-404",
        }
    )
    matching = _sample_taint_violation(file="src\\legacy\\auth.py", line=10)
    wrong_line = _sample_taint_violation(file="src/legacy/auth.py", line=11)
    wrong_file = _sample_taint_violation(file="src/current/auth.py", line=10)
    wrong_rule = _sample_cmd_violation(file="src/legacy/auth.py", line=10)

    outcome = apply_suppressions(
        [matching, wrong_line, wrong_file, wrong_rule],
        [suppression],
        now=now,
    )

    assert outcome.active == [wrong_line, wrong_file, wrong_rule]
    assert len(outcome.suppressed) == 1
    assert outcome.suppressed[0].violation == matching
    assert outcome.suppressed[0].suppression == suppression
    assert outcome.expired == []


# =============================================================================
# SECURITY VALIDATOR, FILE LOADER, AND CLI INTEGRATION TESTS
# =============================================================================


def test_validator_applies_valid_suppression_and_updates_sarif_and_blocking(tmp_path: Path) -> None:
    target_file = tmp_path / "src" / "legacy_emit.py"
    target_file.parent.mkdir(parents=True, exist_ok=True)
    target_file.write_text(
        """\
api_key = "SyntheticSecretSuppressedVal123"
copied = api_key
print(copied)
""",
        encoding="utf-8",
    )
    future_date = (datetime.now(UTC) + timedelta(days=30)).date().isoformat()
    suppressions_file = tmp_path / "suppressions.json"
    suppressions_file.write_text(
        json.dumps(
            {
                "suppressions": [
                    {
                        "rule_id": "AIDSO-TAINT-001",
                        "file_pattern": "src/legacy_*.py",
                        "line": 3,
                        "owner": "appsec@example.com",
                        "reason": "Temporary exception while migrating legacy diagnostics",
                        "expires_at": future_date,
                        "ticket": "SEC-505",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    validator = SecurityValidator(
        ValidatorConfig(
            enable_deterministic=False,
            enable_semantic=True,
            enable_operational=False,
            enable_persistence=False,
            exit_on_critical=False,
            suppressions_path=str(suppressions_file),
        )
    )
    context = _context(str(tmp_path))
    result = validator.validate_file(target_file, context, exit_on_critical=False)

    assert result.passed is True
    assert result.can_proceed is True
    assert result.violations == []
    assert result.layer_breakdown.semantic == 0
    assert len(result.suppressed_findings) == 1
    assert result.suppressed_findings[0].suppression.ticket == "SEC-505"
    assert to_sarif(result)["runs"][0]["results"] == []


def test_validator_rejects_expired_suppression_file_entry_and_blocks(tmp_path: Path) -> None:
    target_file = tmp_path / "src" / "legacy_emit.py"
    target_file.parent.mkdir(parents=True, exist_ok=True)
    target_file.write_text(
        """\
api_key = "SyntheticSecretExpiredSupp123"
copied = api_key
print(copied)
""",
        encoding="utf-8",
    )
    past_date = (datetime.now(UTC) - timedelta(days=2)).date().isoformat()
    suppressions_file = tmp_path / "suppressions.json"
    suppressions_file.write_text(
        json.dumps(
            {
                "suppressions": [
                    {
                        "rule_id": "AIDSO-TAINT-001",
                        "file_pattern": "src/legacy_emit.py",
                        "line": 3,
                        "owner": "appsec@example.com",
                        "reason": "Expired temporary exception",
                        "expires_at": past_date,
                        "ticket": "SEC-506",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    validator = SecurityValidator(
        ValidatorConfig(
            enable_deterministic=False,
            enable_semantic=True,
            enable_operational=False,
            enable_persistence=False,
            exit_on_critical=False,
            suppressions_path=str(suppressions_file),
        )
    )
    result = validator.validate_file(target_file, _context(str(tmp_path)), exit_on_critical=False)

    assert result.passed is False
    assert result.can_proceed is False
    assert len(result.violations) == 1
    assert result.suppressed_findings == []
    assert len(result.expired_suppressions) == 1
    assert result.expired_suppressions[0].ticket == "SEC-506"


def test_loading_incomplete_suppressions_file_strict_fails_closed(tmp_path: Path) -> None:
    suppressions_file = tmp_path / "suppressions.json"
    suppressions_file.write_text(
        json.dumps(
            {
                "suppressions": [
                    {
                        "rule_id": "AIDSO-TAINT-001",
                        "file_pattern": "src/app.py",
                        "owner": "appsec@example.com",
                        "reason": "Missing expiry and ticket",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    with pytest.raises(SuppressionValidationError):
        load_suppressions_from_file(suppressions_file)


def test_cli_accepts_suppressions_file_and_passes_suppressed_scan(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    target_file = tmp_path / "sample.py"
    target_file.write_text(
        'api_key = "SyntheticSecretCliFixture123"\n',
        encoding="utf-8",
    )
    future_date = (datetime.now(UTC) + timedelta(days=14)).date().isoformat()
    suppressions_file = tmp_path / "suppressions.json"
    suppressions_file.write_text(
        json.dumps(
            {
                "suppressions": [
                    {
                        "rule_id": "AIDSO-LLM06-001",
                        "file_pattern": str(target_file),
                        "line": 1,
                        "owner": "sec-eng",
                        "reason": "Synthetic token fixture in test harness",
                        "expires_at": future_date,
                        "ticket": "SEC-777",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    config_factory = ValidatorConfig
    monkeypatch.setattr(
        security_validator,
        "ValidatorConfig",
        lambda **kwargs: config_factory(enable_persistence=False, **kwargs),
    )
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "security-validator",
            "--suppressions",
            str(suppressions_file),
            str(target_file),
        ],
    )

    security_validator.main()
    report = json.loads(capsys.readouterr().out)

    assert report["passed"] is True
    assert report["violations"] == []
    assert report["suppressed_count"] == 1
    assert report["suppressed_findings"][0]["suppression"]["ticket"] == "SEC-777"


def test_taint_visitor_preserves_distinct_sinks_on_same_line() -> None:
    source = """\
import logging
api_key = "SyntheticSecretSameLineSinks123"
print(api_key); logging.info(api_key)
"""
    findings = TaintVisitor().analyze(source, _context(), "same_line_sinks.py")

    assert len(findings) == 2
    assert {finding.sink_type for finding in findings} == {
        DataSinkType.CONSOLE,
        DataSinkType.LOG_FILE,
    }


def test_suppression_accepts_reference_alias_and_globstar_matching() -> None:
    now = datetime(2026, 12, 7, 12, 0, tzinfo=UTC)
    suppression = Suppression.from_dict(
        {
            "rule_id": "AIDSO-TAINT-001",
            "file_pattern": "src/**/legacy/*.py",
            "owner": "platform-sec",
            "reason": "Scoped nested legacy module grace period",
            "expires_at": "2027-01-15T12:00:00Z",
            "reference": "SEC-808",
        }
    )
    nested = _sample_taint_violation(file="src/pkg/sub/legacy/auth.py", line=42)
    shallow = _sample_taint_violation(file="src/legacy/auth.py", line=7)
    outside = _sample_taint_violation(file="src/modern/auth.py", line=7)

    outcome = apply_suppressions([nested, shallow, outside], [suppression], now=now)

    assert outcome.active == [outside]
    assert [item.violation for item in outcome.suppressed] == [nested, shallow]


def test_validator_directory_deduplicates_expired_suppressions_across_files(tmp_path: Path) -> None:
    legacy_dir = tmp_path / "src"
    legacy_dir.mkdir(parents=True, exist_ok=True)
    (legacy_dir / "suppressed_one.py").write_text(
        'api_key = "SyntheticSecretDirOne123"\nprint(api_key)\n',
        encoding="utf-8",
    )
    (legacy_dir / "suppressed_two.py").write_text(
        'api_key = "SyntheticSecretDirTwo123"\nprint(api_key)\n',
        encoding="utf-8",
    )
    (legacy_dir / "active_three.py").write_text(
        'api_key = "SyntheticSecretDirThree123"\nprint(api_key)\n',
        encoding="utf-8",
    )
    future_date = (datetime.now(UTC) + timedelta(days=30)).date().isoformat()
    past_date = (datetime.now(UTC) - timedelta(days=2)).date().isoformat()
    suppressions_file = tmp_path / "suppressions.json"
    suppressions_file.write_text(
        json.dumps(
            {
                "suppressions": [
                    {
                        "rule_id": "AIDSO-TAINT-001",
                        "file_pattern": "src/suppressed_*.py",
                        "line": 2,
                        "owner": "appsec@example.com",
                        "reason": "Allowed across legacy split files",
                        "expires_at": future_date,
                        "ticket": "SEC-901",
                    },
                    {
                        "rule_id": "AIDSO-TAINT-001",
                        "file_pattern": "src/active_three.py",
                        "line": 2,
                        "owner": "appsec@example.com",
                        "reason": "Expired dir suppression",
                        "expires_at": past_date,
                        "ticket": "SEC-902",
                    },
                ]
            }
        ),
        encoding="utf-8",
    )

    validator = SecurityValidator(
        ValidatorConfig(
            enable_deterministic=False,
            enable_semantic=True,
            enable_operational=False,
            enable_persistence=False,
            exit_on_critical=False,
            suppressions_path=str(suppressions_file),
        )
    )
    result = validator.validate_directory(tmp_path, _context(str(tmp_path)))

    assert result.passed is False
    assert len(result.violations) == 1
    assert Path(result.violations[0].file).name == "active_three.py"
    assert len(result.suppressed_findings) == 2
    assert len(result.expired_suppressions) == 1
    assert result.expired_suppressions[0].ticket == "SEC-902"


def test_loading_malformed_suppressions_json_raises_validation_error(tmp_path: Path) -> None:
    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not valid json", encoding="utf-8")
    with pytest.raises(SuppressionValidationError):
        load_suppressions_from_file(bad_json)

    missing_key = tmp_path / "missing_key.json"
    missing_key.write_text(json.dumps({"rules": []}), encoding="utf-8")
    with pytest.raises(SuppressionValidationError):
        load_suppressions_from_file(missing_key)
