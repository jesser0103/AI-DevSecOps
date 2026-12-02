"""Tests for path exclusions used to scope directory scans."""

from security_py.core.security_validator import SecurityValidator, ValidatorConfig


def test_directory_scan_excludes_matching_relative_paths(tmp_path) -> None:
    included_file = tmp_path / "included.py"
    excluded_file = tmp_path / "examples" / "demo.py"
    excluded_file.parent.mkdir()
    included_file.write_text("pass\n", encoding="utf-8")
    excluded_file.write_text(
        'api_key = "sk-1234567890abcdefghijklmnop"\n',
        encoding="utf-8",
    )
    validator = SecurityValidator(
        ValidatorConfig(
            enable_persistence=False,
            exclude_patterns=("examples/demo.py",),
        )
    )

    result = validator.validate_directory(tmp_path)

    assert result.passed
    assert result.violations == []
