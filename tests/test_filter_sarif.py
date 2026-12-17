from __future__ import annotations

import json
from pathlib import Path

import pytest

from scripts.filter_sarif import filter_sarif, main


def _sarif() -> dict:
    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Trivy",
                        "rules": [
                            {
                                "id": "CVE-CRITICAL",
                                "properties": {
                                    "tags": ["security", "vulnerability", "CRITICAL"],
                                    "security-severity": "9.8",
                                },
                            },
                            {
                                "id": "CVE-HIGH",
                                "properties": {"security-severity": "8.1"},
                            },
                            {
                                "id": "CVE-MEDIUM",
                                "properties": {"tags": ["security", "MEDIUM"]},
                            },
                            {
                                "id": "MISCONFIG-LOW",
                                "properties": {"severity": "LOW", "security-severity": "3.0"},
                            },
                        ],
                    }
                },
                "results": [
                    {"ruleId": "CVE-CRITICAL", "level": "error", "message": {"text": "c"}},
                    {"ruleId": "CVE-HIGH", "level": "error", "message": {"text": "h"}},
                    {"ruleId": "CVE-MEDIUM", "level": "warning", "message": {"text": "m"}},
                    {"ruleId": "MISCONFIG-LOW", "level": "note", "message": {"text": "l"}},
                    {
                        "ruleId": "UNKNOWN",
                        "level": "error",
                        "message": {"text": "fallback error"},
                    },
                    {
                        "ruleId": "UNKNOWN",
                        "level": "warning",
                        "message": {"text": "fallback warning"},
                    },
                    {
                        "ruleId": "CVE-MEDIUM",
                        "level": "error",
                        "properties": {"severity": "HIGH"},
                        "message": {"text": "result override"},
                    },
                ],
            }
        ],
    }


def test_filter_sarif_keeps_high_and_critical_results() -> None:
    source = _sarif()
    original = json.dumps(source)
    filtered, kept, total = filter_sarif(source)
    assert (kept, total) == (4, 7)
    messages = [result["message"]["text"] for result in filtered["runs"][0]["results"]]
    assert messages == ["c", "h", "fallback error", "result override"]
    # The source object must not be mutated.
    assert json.dumps(source) == original


def test_filter_sarif_supports_critical_only() -> None:
    filtered, kept, total = filter_sarif(_sarif(), minimum_severity="CRITICAL")
    assert (kept, total) == (1, 7)
    assert filtered["runs"][0]["results"][0]["message"]["text"] == "c"


def test_filter_sarif_resolves_rule_index_and_nested_rule() -> None:
    sarif = {
        "runs": [
            {
                "tool": {
                    "driver": {
                        "rules": [
                            {"id": "missing-id", "properties": {"severity": "HIGH"}},
                            {
                                "id": "nested-high",
                                "properties": {"security-severity": "7.5"},
                            },
                        ]
                    }
                },
                "results": [
                    {"ruleIndex": 0, "message": {"text": "by index"}},
                    {
                        "rule": {"id": "nested-high"},
                        "message": {"text": "by nested rule"},
                    },
                ],
            }
        ]
    }
    filtered, kept, total = filter_sarif(sarif)
    assert (kept, total) == (2, 2)
    assert len(filtered["runs"][0]["results"]) == 2


def test_filter_sarif_rejects_invalid_documents() -> None:
    with pytest.raises(TypeError, match="JSON object"):
        filter_sarif([])  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="runs"):
        filter_sarif({})
    with pytest.raises(ValueError, match="minimum severity"):
        filter_sarif({"runs": []}, minimum_severity="NOPE")


def test_filter_sarif_cli_writes_copy_and_leaves_input_unchanged(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    source = tmp_path / "full.sarif"
    output = tmp_path / "filtered.sarif"
    payload = _sarif()
    source.write_text(json.dumps(payload), encoding="utf-8")
    assert main([str(source), str(output)]) == 0
    assert json.loads(source.read_text(encoding="utf-8")) == payload
    filtered = json.loads(output.read_text(encoding="utf-8"))
    assert len(filtered["runs"][0]["results"]) == 4
    assert "kept 4 of 7 results" in capsys.readouterr().out


def test_filter_sarif_cli_returns_error_for_malformed_input(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    source = tmp_path / "broken.sarif"
    source.write_text("not json", encoding="utf-8")
    assert main([str(source), str(tmp_path / "out.sarif")]) == 1
    assert "cannot read SARIF input" in capsys.readouterr().err
