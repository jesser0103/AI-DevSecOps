"""Temporary fixture for verifying SARIF annotations in pull requests."""

from typing import Any


def vulnerable_test_fixture(expression: str) -> Any:
    """Intentionally unsafe fixture; CI scans it but does not execute it."""
    return eval(expression)
