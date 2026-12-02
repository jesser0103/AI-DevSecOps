"""Regression tests for complete directory scan behavior."""

import pytest

from security_py.core.security_validator import SecurityValidator, ValidatorConfig
from security_py.types.violations import Severity


def _critical_validator() -> SecurityValidator:
    return SecurityValidator(
        ValidatorConfig(
            exit_on_critical=True,
            enable_persistence=False,
        )
    )


def test_directory_scan_collects_critical_findings_from_every_file(tmp_path) -> None:
    vulnerable_files = [
        tmp_path / "first.py",
        tmp_path / "nested" / "second.py",
    ]
    for file_path in vulnerable_files:
        file_path.parent.mkdir(parents=True, exist_ok=True)
        file_path.write_text(
            'api_key = "sk-1234567890abcdefghijklmnop"\n',
            encoding="utf-8",
        )

    result = _critical_validator().validate_directory(tmp_path)

    critical_files = {
        violation.file for violation in result.violations if violation.severity is Severity.CRITICAL
    }
    assert not result.passed
    assert critical_files == {str(path) for path in vulnerable_files}


def test_single_file_scan_still_exits_on_critical(tmp_path) -> None:
    file_path = tmp_path / "vulnerable.py"
    file_path.write_text(
        'api_key = "sk-1234567890abcdefghijklmnop"\n',
        encoding="utf-8",
    )

    with pytest.raises(SystemExit) as exc_info:
        _critical_validator().validate_file(file_path)

    assert exc_info.value.code == 1
