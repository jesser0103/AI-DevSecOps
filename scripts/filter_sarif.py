#!/usr/bin/env python3
"""Filter a SARIF report to high-signal findings for GitHub code scanning.

Trivy emits every severity, including transitive dependency lows and noisy
configuration notes, in its SARIF output. Uploading all of those results makes
code scanning noisy, while the full report is still useful as release and
receipt evidence. This script writes a copy containing only HIGH/CRITICAL
results so the original artifact can be retained unchanged.

Severity is resolved from the result properties, the matching rule's tags or
``security-severity`` score, and finally the SARIF result level as a fallback.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Iterable
from pathlib import Path
from typing import Any

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")
SEVERITY_RANK = {severity: index for index, severity in enumerate(reversed(SEVERITIES))}
# SEVERITY_RANK: UNKNOWN=0, LOW=1, MEDIUM=2, HIGH=3, CRITICAL=4
MINIMUM_SEVERITIES = {"high": "HIGH", "critical": "CRITICAL"}


def _normalize_severity(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    uppercased = value.strip().upper()
    if uppercased in SEVERITIES:
        return uppercased
    return None


def _rule_severity(rule: dict[str, Any] | None) -> str | None:
    if not isinstance(rule, dict):
        return None
    properties = rule.get("properties")
    if not isinstance(properties, dict):
        return None
    explicit = _normalize_severity(properties.get("severity"))
    if explicit is not None:
        return explicit
    tags = properties.get("tags")
    if isinstance(tags, list):
        for tag in tags:
            normalized = _normalize_severity(tag)
            if normalized is not None:
                return normalized
    score = properties.get("security-severity")
    if isinstance(score, (int, float, str)):
        try:
            numeric = float(score)
        except (TypeError, ValueError):
            numeric = None
        if numeric is not None:
            if numeric >= 9.0:
                return "CRITICAL"
            if numeric >= 7.0:
                return "HIGH"
            if numeric >= 4.0:
                return "MEDIUM"
            if numeric > 0.0:
                return "LOW"
            return "UNKNOWN"
    return None


def result_severity(result: dict[str, Any], rules: dict[str, dict[str, Any]]) -> str | None:
    """Resolve a finding's severity using SARIF metadata and Trivy conventions."""
    properties = result.get("properties")
    if isinstance(properties, dict):
        explicit = _normalize_severity(properties.get("severity"))
        if explicit is not None:
            return explicit
        severity = properties.get("severity")
        if isinstance(severity, str) and severity.strip():
            return None
        score = properties.get("security-severity")
        if isinstance(score, (int, float, str)):
            severity_from_score = _rule_severity({"properties": {"security-severity": score}})
            if severity_from_score is not None:
                return severity_from_score
    for rule_id in _result_rule_ids(result):
        severity = _rule_severity(rules.get(rule_id))
        if severity is not None:
            return severity
    if result.get("level") == "error":
        return "HIGH"
    return None


def _result_rule_ids(result: dict[str, Any]) -> Iterable[str]:
    rule_id = result.get("ruleId")
    if isinstance(rule_id, str) and rule_id:
        yield rule_id
    rule = result.get("rule")
    if isinstance(rule, dict):
        nested_id = rule.get("id")
        if isinstance(nested_id, str) and nested_id:
            yield nested_id
    indexes = result.get("ruleIndex")
    if isinstance(indexes, int):
        yield f"#index:{indexes}"


def _run_rules(run: dict[str, Any]) -> tuple[dict[str, dict[str, Any]], list[dict[str, Any]]]:
    tool = run.get("tool")
    driver = tool.get("driver") if isinstance(tool, dict) else None
    rules_list = driver.get("rules") if isinstance(driver, dict) else None
    if not isinstance(rules_list, list):
        return {}, []
    rules: dict[str, dict[str, Any]] = {}
    indexed: list[dict[str, Any]] = []
    for rule in rules_list:
        if not isinstance(rule, dict):
            continue
        indexed.append(rule)
        rule_id = rule.get("id")
        if isinstance(rule_id, str) and rule_id:
            rules[rule_id] = rule
    return rules, indexed


def filter_sarif(
    sarif: dict[str, Any], *, minimum_severity: str = "HIGH"
) -> tuple[dict[str, Any], int, int]:
    """Return a filtered copy of ``sarif`` plus (kept, total) result counts."""
    if not isinstance(sarif, dict):
        raise TypeError("SARIF document must be a JSON object")
    runs = sarif.get("runs")
    if not isinstance(runs, list):
        raise TypeError("SARIF document must contain a runs list")
    threshold = minimum_severity.upper()
    if threshold not in SEVERITY_RANK:
        raise ValueError(f"unsupported minimum severity: {minimum_severity}")
    threshold_rank = SEVERITY_RANK[threshold]
    filtered_runs: list[Any] = []
    kept = 0
    total = 0
    for run in runs:
        if not isinstance(run, dict):
            filtered_runs.append(run)
            continue
        rules, indexed = _run_rules(run)
        raw_results = run.get("results")
        results = raw_results if isinstance(raw_results, list) else []
        filtered_results: list[Any] = []
        for result in results:
            total += 1
            if not isinstance(result, dict):
                continue
            severity = result_severity(result, rules)
            if severity is None:
                rule_index = result.get("ruleIndex")
                if isinstance(rule_index, int) and 0 <= rule_index < len(indexed):
                    severity = _rule_severity(indexed[rule_index])
            if severity is None or SEVERITY_RANK[severity] < threshold_rank:
                continue
            filtered_results.append(result)
            kept += 1
        updated = dict(run)
        updated["results"] = filtered_results
        filtered_runs.append(updated)
    output = dict(sarif)
    output["runs"] = filtered_runs
    return output, kept, total


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="full SARIF report to read")
    parser.add_argument("output", type=Path, help="filtered SARIF report to write")
    parser.add_argument(
        "--minimum-severity",
        choices=sorted(MINIMUM_SEVERITIES),
        default="high",
        help="lowest severity to keep in the code-scanning copy (default: high)",
    )
    args = parser.parse_args(argv)
    try:
        source = json.loads(args.input.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"error: cannot read SARIF input {args.input}: {exc}", file=sys.stderr)
        return 1
    try:
        filtered, kept, total = filter_sarif(
            source, minimum_severity=MINIMUM_SEVERITIES[args.minimum_severity]
        )
    except (TypeError, ValueError) as exc:
        print(f"error: invalid SARIF input {args.input}: {exc}", file=sys.stderr)
        return 1
    try:
        args.output.write_text(
            json.dumps(filtered, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
    except OSError as exc:
        print(f"error: cannot write filtered SARIF {args.output}: {exc}", file=sys.stderr)
        return 1
    print(
        f"{args.input}: kept {kept} of {total} results at "
        f"{MINIMUM_SEVERITIES[args.minimum_severity]} or above -> {args.output}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
