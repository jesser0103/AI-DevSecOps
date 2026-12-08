"""End-to-end tests for the offline adversarial corpus benchmark."""

import json
import subprocess
import sys
from pathlib import Path

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
BENCHMARK_SCRIPT = REPOSITORY_ROOT / "scripts" / "benchmark_adversarial_corpus.py"


def test_offline_benchmark_writes_metrics_and_records_ai_as_disabled(tmp_path: Path) -> None:
    report_path = tmp_path / "benchmark.json"
    subprocess.run(
        [
            sys.executable,
            str(BENCHMARK_SCRIPT),
            "--iterations",
            "2",
            "--output",
            str(report_path),
        ],
        cwd=REPOSITORY_ROOT,
        capture_output=True,
        text=True,
        check=True,
    )

    report = json.loads(report_path.read_text(encoding="utf-8"))
    metrics = report["metrics"]

    assert report["corpus_version"] == "1.0.0"
    assert report["configuration"]["ai_auditor_enabled"] is False
    assert metrics["total_cases"] == 22
    assert metrics["true_positives"] == 11
    assert metrics["false_negatives"] == 0
    assert metrics["true_negatives"] == 11
    assert metrics["false_positives"] == 0
    assert metrics["precision"] == 1.0
    assert metrics["recall"] == 1.0
    assert metrics["false_positive_rate"] == 0.0
    assert metrics["expectation_mismatches"] == 0
    assert metrics["measured_scans"] == 44
    assert metrics["llm_disagreement_rate"] is None
