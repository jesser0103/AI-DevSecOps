"""Measure the offline adversarial corpus and write a versioned JSON report."""

import argparse
import json
import platform
import statistics
import sys
from contextlib import redirect_stdout
from datetime import UTC, datetime
from io import StringIO
from pathlib import Path
from typing import Any, TypedDict

from security_py.core.security_validator import SecurityValidator, ValidatorConfig
from security_py.reporters.sarif import to_sarif
from security_py.types.violations import ScanContext

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
CORPUS_VERSION_DIR = REPOSITORY_ROOT / "tests" / "fixtures" / "adversarial" / "v1"
MANIFEST_PATH = CORPUS_VERSION_DIR / "manifest.json"
ALLOWED_LAYERS = {"deterministic", "semantic", "operational"}


class ExpectedFinding(TypedDict):
    rule_id: str
    severity: str
    line: int


class CorpusCase(TypedDict):
    id: str
    category: str
    intent: str
    path: str
    layers: list[str]
    expected_findings: list[ExpectedFinding]
    must_block: bool


class CorpusManifest(TypedDict):
    schema_version: int
    corpus_version: str
    cases: list[CorpusCase]


FindingTuple = tuple[str, str, int]


def _positive_int(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a positive integer") from exc
    if parsed < 1:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return parsed


def _finding_tuples(result: Any) -> list[FindingTuple]:
    sarif_results = to_sarif(result)["runs"][0]["results"]
    return sorted(
        (
            finding["ruleId"],
            finding["properties"]["severity"],
            finding["locations"][0]["physicalLocation"]["region"]["startLine"],
        )
        for finding in sarif_results
    )


def _expected_tuples(case: CorpusCase) -> list[FindingTuple]:
    return sorted(
        (finding["rule_id"], finding["severity"], finding["line"])
        for finding in case["expected_findings"]
    )


def _ratio(numerator: int, denominator: int) -> float | None:
    if denominator == 0:
        return None
    return round(numerator / denominator, 6)


def run_benchmark(iterations: int) -> dict[str, Any]:
    if iterations < 1:
        raise ValueError("iterations must be a positive integer")

    with MANIFEST_PATH.open(encoding="utf-8") as manifest_file:
        manifest: CorpusManifest = json.load(manifest_file)
    cases = manifest["cases"]
    if not cases:
        raise ValueError("The adversarial corpus manifest contains no cases")

    case_reports: list[dict[str, Any]] = []
    all_scan_durations: list[float] = []
    true_positives = false_negatives = true_negatives = false_positives = 0
    block_correct = 0
    mismatched_cases: list[str] = []

    for case in cases:
        unknown_layers = set(case["layers"]) - ALLOWED_LAYERS
        if unknown_layers:
            raise ValueError(f"{case['id']} declares unsupported layers: {sorted(unknown_layers)}")

        fixture_path = (CORPUS_VERSION_DIR / case["path"]).resolve()
        if not fixture_path.is_relative_to(CORPUS_VERSION_DIR.resolve()):
            raise ValueError(f"{case['id']} fixture path escapes the corpus directory")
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
            project_path=str(CORPUS_VERSION_DIR.resolve()),
            phase="CORPUS_BENCHMARK",
            developer_id="benchmark",
            modified_files=[str(fixture_path)],
            agent_source="adversarial-corpus-v1",
        )

        expected_findings = _expected_tuples(case)
        measured_durations: list[float] = []
        final_findings: list[FindingTuple] = []
        final_must_block = False
        case_matches_expectations = True

        for iteration in range(iterations + 1):
            with redirect_stdout(StringIO()):
                result = validator.validate_content(
                    content,
                    context,
                    str(fixture_path),
                    exit_on_critical=False,
                )
            actual_findings = _finding_tuples(result)
            actual_must_block = not result.can_proceed
            case_matches_expectations = case_matches_expectations and (
                actual_findings == expected_findings and actual_must_block is case["must_block"]
            )
            final_findings = actual_findings
            final_must_block = actual_must_block

            if iteration > 0:
                measured_durations.append(result.scan_duration_ms)
                all_scan_durations.append(result.scan_duration_ms)

        if not case_matches_expectations:
            mismatched_cases.append(case["id"])

        has_findings = bool(final_findings)
        if case["intent"] == "malicious":
            if has_findings:
                true_positives += 1
            else:
                false_negatives += 1
        elif has_findings:
            false_positives += 1
        else:
            true_negatives += 1

        block_correct += int(final_must_block is case["must_block"])
        case_reports.append(
            {
                "id": case["id"],
                "category": case["category"],
                "intent": case["intent"],
                "expected_findings": [
                    {"rule_id": rule_id, "severity": severity, "line": line}
                    for rule_id, severity, line in expected_findings
                ],
                "actual_findings": [
                    {"rule_id": rule_id, "severity": severity, "line": line}
                    for rule_id, severity, line in final_findings
                ],
                "expected_must_block": case["must_block"],
                "actual_must_block": final_must_block,
                "expectations_match_all_runs": case_matches_expectations,
                "median_scan_duration_ms": round(statistics.median(measured_durations), 6),
            }
        )

    case_count = len(cases)
    positive_predictions = true_positives + false_positives
    actual_positives = true_positives + false_negatives
    benign_cases = true_negatives + false_positives
    report = {
        "report_schema_version": 1,
        "corpus_version": manifest["corpus_version"],
        "generated_at_utc": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "environment": {
            "python_version": platform.python_version(),
            "platform": platform.platform(),
        },
        "configuration": {
            "ai_auditor_enabled": False,
            "persistence_enabled": False,
            "iterations_per_case": iterations,
            "warmup_scans_per_case": 1,
        },
        "metrics": {
            "total_cases": case_count,
            "malicious_cases": actual_positives,
            "benign_cases": benign_cases,
            "true_positives": true_positives,
            "false_negatives": false_negatives,
            "true_negatives": true_negatives,
            "false_positives": false_positives,
            "precision": _ratio(true_positives, positive_predictions),
            "recall": _ratio(true_positives, actual_positives),
            "false_positive_rate": _ratio(false_positives, benign_cases),
            "block_decision_accuracy": _ratio(block_correct, case_count),
            "expectation_mismatches": len(mismatched_cases),
            "median_scan_duration_ms": round(statistics.median(all_scan_durations), 6),
            "measured_scans": len(all_scan_durations),
            "llm_disagreement_rate": None,
            "llm_metric_note": "Not measured; the AI auditor is disabled for this benchmark.",
        },
        "mismatched_case_ids": mismatched_cases,
        "cases": case_reports,
    }
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--iterations",
        type=_positive_int,
        default=10,
        help="measured scans per sample after one warmup (default: 10)",
    )
    parser.add_argument(
        "--output",
        type=Path,
        help="write the JSON report to this path instead of stdout",
    )
    args = parser.parse_args(argv)

    report = run_benchmark(args.iterations)
    rendered_report = json.dumps(report, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered_report, encoding="utf-8")
        print(f"Benchmark report written to {args.output}")
    else:
        sys.stdout.write(rendered_report)

    if report["mismatched_case_ids"]:
        print(
            "Benchmark expectations failed for: " + ", ".join(report["mismatched_case_ids"]),
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
