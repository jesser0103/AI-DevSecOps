"""Tests for SARIF serialization and CLI output formats."""

import json
import sys
from hashlib import sha256

import pytest

from security_py.core import security_validator
from security_py.core.security_validator import (
    EnhancedValidationResult,
    LayerBreakdown,
    ReviewStatus,
    ValidatorConfig,
)
from security_py.reporters.sarif import to_sarif
from security_py.types.violations import (
    PolicyViolation,
    SecurityViolation,
    SemanticViolation,
    Severity,
)


def _result(*violations: SecurityViolation) -> EnhancedValidationResult:
    return EnhancedValidationResult(
        passed=not violations,
        violations=list(violations),
        scan_duration_ms=1.5,
        can_proceed=not violations,
        requires_override=bool(violations),
        layer_breakdown=LayerBreakdown(deterministic=len(violations)),
        deterministic_violations=list(violations),
        review_status=ReviewStatus.PENDING,
    )


def _violation(
    severity: Severity = Severity.HIGH,
    file: str = "src/app.py",
    line: int = 12,
) -> SecurityViolation:
    return SecurityViolation(
        severity=severity,
        category="COMMAND_INJECTION",
        title="COMMAND_INJECTION: CMD-001",
        description="A shell command uses untrusted input.",
        file=file,
        line=line,
        code_snippet="subprocess.run(command, shell=True)",
        recommendation="Pass arguments without a shell.",
        cwe_reference="CWE-78",
    )


def test_sarif_contains_rule_severity_and_source_location() -> None:
    sarif = to_sarif(_result(_violation()))
    run = sarif["runs"][0]
    result = run["results"][0]

    assert sarif["version"] == "2.1.0"
    assert run["tool"]["driver"]["name"] == "security_py"
    assert run["tool"]["driver"]["rules"][0]["id"] == "AIDSO-CMD-001"
    assert result["ruleId"] == "AIDSO-CMD-001"
    assert result["level"] == "error"
    assert result["locations"][0]["physicalLocation"] == {
        "artifactLocation": {"uri": "src/app.py"},
        "region": {
            "startLine": 12,
            "snippet": {"text": "subprocess.run(command, shell=True)"},
        },
    }
    assert result["properties"]["cweReference"] == "CWE-78"
    assert result["properties"]["remediation"] == "Pass arguments without a shell."
    assert result["properties"]["confidence"] is None
    assert result["properties"]["confidenceStatus"] == "unavailable"
    assert run["tool"]["driver"]["rules"][0]["properties"]["tags"] == [
        "external/cwe/cwe-78",
    ]
    json.dumps(sarif)


def test_sarif_fingerprint_is_stable_and_location_sensitive() -> None:
    first = to_sarif(_result(_violation()))["runs"][0]["results"][0]
    same_location = to_sarif(_result(_violation()))["runs"][0]["results"][0]
    moved_location = to_sarif(_result(_violation(line=13)))["runs"][0]["results"][0]

    fingerprint = first["partialFingerprints"]["primaryLocationLineHash"]
    assert fingerprint == same_location["partialFingerprints"]["primaryLocationLineHash"]
    assert fingerprint != moved_location["partialFingerprints"]["primaryLocationLineHash"]
    assert fingerprint == sha256(f"AIDSO-CMD-001\0src/app.py\0{12}".encode()).hexdigest()


def test_sarif_uses_stable_rule_ids_for_semantic_and_policy_findings() -> None:
    semantic_base = _violation()
    semantic = SemanticViolation(
        **{
            **semantic_base.__dict__,
            "category": "SEMANTIC_TAINT",
            "title": "Tainted Data Flow Detected",
        },
        taint_flow=None,
    )
    policy = PolicyViolation(
        **_violation().__dict__,
        policy_id="POL-007",
        policy_name="Protected source",
    )

    sarif = to_sarif(_result(semantic, policy))
    rule_ids = {finding["ruleId"] for finding in sarif["runs"][0]["results"]}

    assert rule_ids == {"AIDSO-TAINT-001", "AIDSO-POL-007"}


def test_sarif_normalizes_path_before_fingerprinting() -> None:
    plain = to_sarif(_result(_violation(file="src/app.py")))["runs"][0]["results"][0]
    normalized = to_sarif(_result(_violation(file="src/../src/app.py")))["runs"][0]["results"][0]

    assert (
        plain["partialFingerprints"]["primaryLocationLineHash"]
        == normalized["partialFingerprints"]["primaryLocationLineHash"]
    )


@pytest.mark.parametrize(
    ("severity", "expected_level"),
    [
        (Severity.CRITICAL, "error"),
        (Severity.HIGH, "error"),
        (Severity.MEDIUM, "warning"),
        (Severity.LOW, "note"),
    ],
)
def test_sarif_maps_severity(severity: Severity, expected_level: str) -> None:
    assert to_sarif(_result(_violation(severity)))["runs"][0]["results"][0]["level"] == (
        expected_level
    )


def test_sarif_omits_location_for_virtual_content() -> None:
    result = to_sarif(_result(_violation(file="<string>")))

    assert "locations" not in result["runs"][0]["results"][0]


class _StubValidator:
    result: EnhancedValidationResult

    def __init__(self, config: security_validator.ValidatorConfig):
        assert not config.exit_on_critical

    def validate_file(self, _path):
        return self.result

    def validate_directory(self, _path):
        return self.result

    def get_security_score(self, _result):
        return 75


@pytest.mark.parametrize(
    ("arguments", "expected_version"),
    [
        ([], None),
        (["--format", "sarif"], "2.1.0"),
    ],
)
def test_cli_outputs_json_by_default_and_sarif_when_requested(
    monkeypatch,
    capsys,
    tmp_path,
    arguments: list[str],
    expected_version: str | None,
) -> None:
    scan_file = tmp_path / "sample.py"
    scan_file.write_text("pass\n", encoding="utf-8")
    _StubValidator.result = _result(_violation())
    monkeypatch.setattr(security_validator, "SecurityValidator", _StubValidator)
    monkeypatch.setattr(
        sys, "argv", ["security-validator", *arguments, "--no-exit", str(scan_file)]
    )

    security_validator.main()
    captured = capsys.readouterr()

    report = json.loads(captured.out)
    if expected_version is None:
        assert report["passed"] is False
        assert report["violations"][0]["category"] == "COMMAND_INJECTION"
    else:
        assert report["version"] == expected_version
        assert report["runs"][0]["results"][0]["ruleId"] == "AIDSO-CMD-001"


def test_cli_prints_failing_json_before_returning_nonzero(
    monkeypatch,
    capsys,
    tmp_path,
) -> None:
    scan_file = tmp_path / "sample.py"
    scan_file.write_text("pass\n", encoding="utf-8")
    _StubValidator.result = _result(_violation(Severity.CRITICAL))
    monkeypatch.setattr(security_validator, "SecurityValidator", _StubValidator)
    monkeypatch.setattr(sys, "argv", ["security-validator", str(scan_file)])

    with pytest.raises(SystemExit) as exc_info:
        security_validator.main()

    captured = capsys.readouterr()
    report = json.loads(captured.out)
    assert exc_info.value.code == 1
    assert report["passed"] is False


def test_cli_reports_clean_scan_as_pass(
    monkeypatch,
    capsys,
    tmp_path,
) -> None:
    scan_file = tmp_path / "clean.py"
    scan_file.write_text("print('hello')\n", encoding="utf-8")
    _StubValidator.result = _result()
    monkeypatch.setattr(security_validator, "SecurityValidator", _StubValidator)
    monkeypatch.setattr(sys, "argv", ["security-validator", str(scan_file)])

    security_validator.main()

    report = json.loads(capsys.readouterr().out)
    assert report["passed"] is True
    assert report["violations"] == []


def test_cli_exports_real_finding_and_fails_scan(
    monkeypatch,
    capsys,
    tmp_path,
) -> None:
    scan_file = tmp_path / "vulnerable.py"
    scan_file.write_text(
        'api_key = "sk-1234567890abcdefghijklmnop"\n',
        encoding="utf-8",
    )
    config_factory = ValidatorConfig
    monkeypatch.setattr(
        security_validator,
        "ValidatorConfig",
        lambda **kwargs: config_factory(enable_persistence=False, **kwargs),
    )
    monkeypatch.setattr(sys, "argv", ["security-validator", "--format", "sarif", str(scan_file)])

    with pytest.raises(SystemExit) as exc_info:
        security_validator.main()

    report = json.loads(capsys.readouterr().out)
    findings = report["runs"][0]["results"]
    assert exc_info.value.code == 1
    assert report["version"] == "2.1.0"
    assert any(finding["ruleId"] == "AIDSO-LLM06-001" for finding in findings)
    assert all(finding["partialFingerprints"] for finding in findings)
