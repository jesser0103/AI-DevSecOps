"""Temporary fixture for verifying SARIF annotations in pull requests."""

from typing import Any


def vulnerable_test_fixture(expression: str) -> Any:
    return eval(expression)
