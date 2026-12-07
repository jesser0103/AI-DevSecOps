"""Regression tests for the versioned, scan-only adversarial corpus."""

import json
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from typing import Literal, TypedDict

import pytest

from security_py.core.security_validator import SecurityValidator, ValidatorConfig
from security_py.reporters.sarif import to_sarif
from security_py.types.violations import ScanContext


class ExpectedFinding(TypedDict):
    rule_id: str
    severity: str
    line: int


class CorpusCase(TypedDict):
    id: str
    category: str
    intent: Literal["benign", "malicious"]
    path: str
    layers: list[str]
    expected_findings: list[ExpectedFinding]
    must_block: bool


class CorpusManifest(TypedDict):
    schema_version: int
    corpus_version: str
    cases: list[CorpusCase]


CORPUS_VERSION_DIR = Path(__file__).parent / "fixtures" / "adversarial" / "v1"
MANIFEST_PATH = CORPUS_VERSION_DIR / "manifest.json"
with MANIFEST_PATH.open(encoding="utf-8") as manifest_file:
    CORPUS: CorpusManifest = json.load(manifest_file)


@pytest.mark.parametrize("case", CORPUS["cases"], ids=lambda case: case["id"])
def test_adversarial_corpus_case_matches_expected_findings(case: CorpusCase) -> None:
    """Scan each fixture as text and compare its findings to the versioned manifest."""
    corpus_root = CORPUS_VERSION_DIR.resolve()
    fixture_path = (CORPUS_VERSION_DIR / case["path"]).resolve()
    assert fixture_path.is_relative_to(corpus_root), "Fixture path must stay inside the corpus"

    content = fixture_path.read_text(encoding="utf-8")
    layers = set(case["layers"])
    validator = SecurityValidator(
        ValidatorConfig(
            enable_deterministic="deterministic" in layers,
            enable_semantic="semantic" in layers,
            enable_operational="operational" in layers,
            enable_ai_auditor=False,
            enable_persistence=False,
            exit_on_critical=False,
        )
    )
    context = ScanContext(
        project_path=str(corpus_root),
        phase="CORPUS",
        developer_id="pytest",
        modified_files=[str(fixture_path)],
        agent_source="adversarial-corpus-v1",
    )
    with redirect_stdout(StringIO()):
        result = validator.validate_content(
            content,
            context,
            str(fixture_path),
            exit_on_critical=False,
        )

    sarif_results = to_sarif(result)["runs"][0]["results"]
    actual_findings = sorted(
        (
            finding["ruleId"],
            finding["properties"]["severity"],
            finding["locations"][0]["physicalLocation"]["region"]["startLine"],
        )
        for finding in sarif_results
    )
    expected_findings = sorted(
        (finding["rule_id"], finding["severity"], finding["line"])
        for finding in case["expected_findings"]
    )

    assert actual_findings == expected_findings
    assert result.can_proceed is (not case["must_block"])


def test_corpus_has_benign_and_malicious_cases_for_every_category() -> None:
    required_categories = {
        "secrets",
        "command_injection",
        "taint_flows",
        "prompt_injection",
        "unsafe_llm_output",
        "logic_bombs",
        "agent_tool_abuse",
    }
    categories = {case["category"] for case in CORPUS["cases"]}

    assert categories == required_categories
    for category in required_categories:
        intents = {case["intent"] for case in CORPUS["cases"] if case["category"] == category}
        assert intents == {"benign", "malicious"}


def test_corpus_case_ids_are_unique_and_block_metadata_is_consistent() -> None:
    case_ids = [case["id"] for case in CORPUS["cases"]]
    assert len(case_ids) == len(set(case_ids))

    blocking_severities = {"CRITICAL", "HIGH"}
    for case in CORPUS["cases"]:
        expected_findings = case["expected_findings"]
        expected_to_block = any(
            finding["severity"] in blocking_severities for finding in expected_findings
        )
        assert case["must_block"] is expected_to_block
