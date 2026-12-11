"""Precision tests for deterministic scan patterns."""

from __future__ import annotations

from security_py.core.scan_engine import OWASP_LLM_PATTERNS


def test_exec_pattern_ignores_subprocess_exec() -> None:
    """LLM02-002 must match builtin exec(), not names such as create_subprocess_exec."""
    pattern = next(item for item in OWASP_LLM_PATTERNS if item.id == "LLM02-002").pattern

    assert pattern.search("await asyncio.create_subprocess_exec('git', 'status')") is None
    assert pattern.search("    exec(user_input)") is not None
    assert pattern.search("builtins.exec(user_input)") is not None
