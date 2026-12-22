"""Tests for the fail-closed Kyverno PolicyReport promotion gate."""

from __future__ import annotations

import io
import json
from dataclasses import replace
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from scripts import check_policy_reports as gate

NOW = datetime(2026, 12, 20, 12, 0, tzinfo=UTC)
EXPECTED = ["aida-pod-security-audit", "aida-workload-baseline-audit"]


def _result(
    policy: str = "aida-pod-security-audit",
    *,
    rule: str = "validation",
    result: str = "pass",
    severity: str = "high",
    message: str = "ok",
) -> dict[str, Any]:
    return {
        "policy": policy,
        "rule": rule,
        "result": result,
        "severity": severity,
        "message": message,
    }


def _report(
    *results: dict[str, Any],
    name: str = "aida-pod",
    namespace: str | None = "ai-devsecops-staging",
    kind: str = "PolicyReport",
) -> dict[str, Any]:
    metadata: dict[str, Any] = {"name": name, "labels": {"secret": "not-returned"}}
    if namespace is not None:
        metadata["namespace"] = namespace
    return {
        "apiVersion": "wgpolicyk8s.io/v1alpha2",
        "kind": kind,
        "metadata": metadata,
        "scope": {"kind": "Pod", "name": "aida-good"},
        "results": list(results),
    }


def _passing_reports() -> list[dict[str, Any]]:
    return [
        _report(
            _result("aida-pod-security-audit"),
            _result("aida-workload-baseline-audit", rule="autogen-cronjob"),
        )
    ]


def _exception(**overrides: Any) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "kind": "PolicyReport",
        "namespace": "ai-devsecops-staging",
        "report": "aida-pod",
        "policy": "aida-pod-security-audit",
        "rule": "validation",
        "owner": "platform-security",
        "reason": "Fixture risk accepted for promotion drill",
        "ticket": "SEC-123",
        "expiry": "2026-12-20",
    }
    entry.update(overrides)
    return entry


def _write_exceptions(tmp_path: Path, entries: list[dict[str, Any]]) -> Path:
    path = tmp_path / "exceptions.json"
    path.write_text(json.dumps({"exceptions": entries}), encoding="utf-8")
    return path


def test_passing_reports_produce_machine_readable_pass_summary() -> None:
    reports, invalid, filtered = gate.normalize_gate_documents(
        {"kind": "List", "items": _passing_reports()}
    )
    summary = gate.evaluate_reports(
        reports,
        expected_policies=EXPECTED,
        invalid_reports=invalid,
        filtered_reports=filtered,
        now=NOW,
    )

    assert summary["ok"] is True
    assert summary["decision"] == "pass"
    assert summary["reports"] == 1
    assert summary["filtered_reports"] == 0
    assert summary["expected_policies"] == EXPECTED
    assert summary["results"] == {
        "pass": 2,
        "fail": 0,
        "warn": 0,
        "error": 0,
        "skip": 0,
    }
    assert summary["missing_policies"] == []
    assert summary["blocking_reasons"] == []
    serialized = json.dumps(summary)
    assert "not-returned" not in serialized
    assert "aida-good" not in serialized


def test_missing_expected_policy_empty_input_and_error_results_fail_closed() -> None:
    reports, _, _ = gate.normalize_gate_documents(_report(_result("aida-pod-security-audit")))
    summary = gate.evaluate_reports(reports, expected_policies=EXPECTED, now=NOW)
    assert summary["ok"] is False
    assert summary["decision"] == "fail"
    assert summary["missing_policies"] == ["aida-workload-baseline-audit"]
    assert any("missing expected policies" in reason for reason in summary["blocking_reasons"])

    empty = gate.evaluate_reports([], expected_policies=EXPECTED, now=NOW)
    assert empty["ok"] is False
    assert empty["missing_policies"] == EXPECTED

    error_reports, _, _ = gate.normalize_gate_documents(
        _report(
            _result("aida-pod-security-audit", result="error"),
            _result("aida-workload-baseline-audit"),
        )
    )
    error_summary = gate.evaluate_reports(error_reports, expected_policies=EXPECTED, now=NOW)
    assert error_summary["ok"] is False
    assert error_summary["error_results_total"] == 1
    assert error_summary["error_results"][0]["result"] == "error"
    assert any("returned error" in reason for reason in error_summary["blocking_reasons"])


def test_fail_and_warn_require_matching_unexpired_exception(tmp_path: Path) -> None:
    reports, _, _ = gate.normalize_gate_documents(
        _report(
            _result("aida-pod-security-audit", result="fail", message="secret-message"),
            _result("aida-workload-baseline-audit", result="warn", rule="other"),
        )
    )
    without = gate.evaluate_reports(reports, expected_policies=EXPECTED, now=NOW)
    assert without["ok"] is False
    assert without["unaccepted_results_total"] == 2
    assert {item["result"] for item in without["unaccepted_results"]} == {"fail", "warn"}
    assert "secret-message" not in json.dumps(without)

    exceptions = gate.load_exceptions(
        str(
            _write_exceptions(
                tmp_path,
                [
                    _exception(expiry="2026-12-20"),
                    _exception(
                        policy="aida-workload-baseline-audit",
                        rule="other",
                        expiry="2026-12-21",
                    ),
                ],
            )
        )
    )
    accepted = gate.evaluate_reports(
        reports,
        expected_policies=EXPECTED,
        exceptions=exceptions,
        now=NOW,
    )
    assert accepted["ok"] is True
    assert accepted["accepted_exceptions_total"] == 2
    first = accepted["accepted_exceptions"][0]
    assert first["owner"] == "platform-security"
    assert first["ticket"] == "SEC-123"
    assert first["reason"] == "Fixture risk accepted for promotion drill"
    assert first["expiry"] == "2026-12-20"
    assert accepted["accepted_exceptions"][1]["expiry"] == "2026-12-21"


def test_expired_and_mismatched_exceptions_do_not_accept_failures(tmp_path: Path) -> None:
    reports, _, _ = gate.normalize_gate_documents(
        _report(
            _result("aida-pod-security-audit", result="fail"),
            _result("aida-workload-baseline-audit"),
        )
    )
    expired = gate.load_exceptions(
        str(_write_exceptions(tmp_path, [_exception(expiry="2026-12-19")]))
    )
    summary = gate.evaluate_reports(
        reports,
        expected_policies=EXPECTED,
        exceptions=expired,
        now=NOW,
    )
    assert summary["ok"] is False
    assert summary["unaccepted_results_total"] == 1
    assert summary["expired_exceptions"][0]["expiry"] == "2026-12-19"
    assert summary["unused_exceptions"] == []

    mismatch_path = _write_exceptions(
        tmp_path,
        [
            _exception(
                namespace="ai-devsecops-dev",
                expiry="2026-12-21",
            )
        ],
    )
    mismatch = gate.load_exceptions(str(mismatch_path))
    mismatch_summary = gate.evaluate_reports(
        reports,
        expected_policies=EXPECTED,
        exceptions=mismatch,
        now=NOW,
    )
    assert mismatch_summary["ok"] is False
    assert mismatch_summary["unaccepted_results_total"] == 1
    assert mismatch_summary["unused_exceptions"][0]["namespace"] == "ai-devsecops-dev"


def test_exceptions_file_schema_is_strictly_validated(tmp_path: Path) -> None:
    bad_payloads: list[Any] = [
        [],
        {"exceptions": {}},
        {"exceptions": [], "extra": True},
        {"exceptions": [_exception(unknown="x")]},
        {"exceptions": [_exception(kind="ConfigMap")]},
        {"exceptions": [_exception(namespace="UPPER")]},
        {"exceptions": [_exception(namespace=None)]},
        {"exceptions": [_exception(kind="ClusterPolicyReport")]},
        {"exceptions": [_exception(report="bad report name")]},
        {"exceptions": [_exception(policy="bad policy name!")]},
        {"exceptions": [_exception(rule="bad rule!")]},
        {"exceptions": [_exception(owner="")]},
        {"exceptions": [_exception(reason="line\nbreak")]},
        {"exceptions": [_exception(ticket="")]},
        {"exceptions": [_exception(expiry="2026-13-01")]},
        {"exceptions": [_exception(expiry="2026/12/20")]},
        {"exceptions": [_exception(), _exception()]},
    ]
    for index, payload in enumerate(bad_payloads):
        path = tmp_path / f"bad-{index}.json"
        path.write_text(json.dumps(payload), encoding="utf-8")
        with pytest.raises(gate.PromotionGateError):
            gate.load_exceptions(str(path))

    missing_rule = _exception()
    missing_rule.pop("rule")
    path = tmp_path / "missing-rule.json"
    path.write_text(json.dumps({"exceptions": [missing_rule]}), encoding="utf-8")
    with pytest.raises(gate.PromotionGateError, match="rule"):
        gate.load_exceptions(str(path))

    cluster = _exception(kind="ClusterPolicyReport", namespace=None)
    path = tmp_path / "cluster.json"
    path.write_text(json.dumps({"exceptions": [cluster]}), encoding="utf-8")
    loaded = gate.load_exceptions(str(path))
    assert loaded[0].kind == "ClusterPolicyReport"
    assert loaded[0].namespace is None

    with pytest.raises(gate.PromotionGateError, match="unknown field"):
        path.write_text(json.dumps({"exceptions": [], "extra": True}), encoding="utf-8")
        gate.load_exceptions(str(path))
    with pytest.raises(gate.PromotionGateError, match="cannot read"):
        gate.load_exceptions(str(tmp_path / "missing.json"))
    path.write_text("{not json", encoding="utf-8")
    with pytest.raises(gate.PromotionGateError, match="cannot read"):
        gate.load_exceptions(str(path))


def test_invalid_and_duplicate_reports_block_and_namespace_filtering_applies() -> None:
    duplicate = _report(_result("aida-pod-security-audit"), _result("aida-workload-baseline-audit"))
    dev = _report(
        _result("aida-pod-security-audit", result="fail"),
        name="dev-report",
        namespace="ai-devsecops-dev",
    )
    cluster = _report(
        _result("aida-pod-security-audit", result="fail"),
        name="cluster-report",
        namespace=None,
        kind="ClusterPolicyReport",
    )
    invalid = {"kind": "ConfigMap", "metadata": {"name": "not-a-report"}}
    payload = {
        "kind": "List",
        "items": [duplicate, duplicate, dev, cluster, invalid],
    }

    reports, invalid_reasons, filtered = gate.normalize_gate_documents(
        payload,
        namespaces=frozenset({"ai-devsecops-staging"}),
    )
    assert len(reports) == 1
    assert filtered == 2
    assert len(invalid_reasons) == 2
    summary = gate.evaluate_reports(
        reports,
        expected_policies=EXPECTED,
        invalid_reports=invalid_reasons,
        filtered_reports=filtered,
        now=NOW,
    )
    assert summary["ok"] is False
    assert summary["reports"] == 1
    assert summary["filtered_reports"] == 2
    assert summary["invalid_reports_total"] == 2
    assert any("invalid or duplicated" in reason for reason in summary["blocking_reasons"])

    with pytest.raises(gate.PolicyReportFormatError):
        gate.normalize_gate_documents({"kind": "List", "items": "not-a-list"})


def test_cluster_policy_reports_are_supported_without_namespace_filter() -> None:
    reports, invalid, filtered = gate.normalize_gate_documents(
        _report(
            _result("aida-pod-security-audit"),
            _result("aida-workload-baseline-audit"),
            name="cluster-report",
            namespace=None,
            kind="ClusterPolicyReport",
        )
    )
    assert invalid == []
    assert filtered == 0
    summary = gate.evaluate_reports(
        reports,
        expected_policies=EXPECTED,
        now=NOW,
    )
    assert summary["ok"] is True
    assert reports[0]["kind"] == "ClusterPolicyReport"


def test_summary_detail_lists_are_bounded_but_totals_are_complete() -> None:
    failing = [
        _result("aida-pod-security-audit", result="fail", rule=f"rule-{index}")
        for index in range(gate.MAX_SUMMARY_DETAILS + 7)
    ]
    reports, _, _ = gate.normalize_gate_documents(
        _report(*failing, _result("aida-workload-baseline-audit"))
    )
    summary = gate.evaluate_reports(reports, expected_policies=EXPECTED, now=NOW)
    assert summary["ok"] is False
    assert summary["unaccepted_results_total"] == gate.MAX_SUMMARY_DETAILS + 7
    assert len(summary["unaccepted_results"]) == gate.MAX_SUMMARY_DETAILS
    assert "unaccepted_results_total" in json.dumps(summary)


def test_duplicate_reports_across_input_files_fail_closed(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    report = _report(
        _result("aida-pod-security-audit"),
        _result("aida-workload-baseline-audit"),
    )
    first = tmp_path / "first.json"
    second = tmp_path / "second.json"
    first.write_text(json.dumps(report), encoding="utf-8")
    second.write_text(json.dumps(report), encoding="utf-8")
    args = [arg for policy in EXPECTED for arg in ("--expected-policy", policy)]

    exit_code = gate.main([str(first), str(second), *args])
    assert exit_code == 1
    summary = json.loads(capsys.readouterr().out)
    assert summary["ok"] is False
    assert summary["reports"] == 1
    assert summary["invalid_reports_total"] == 1
    assert any("invalid or duplicated" in reason for reason in summary["blocking_reasons"])


def test_cli_reads_files_stdin_and_cluster_with_expected_exit_codes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    expected_args = [arg for policy in EXPECTED for arg in ("--expected-policy", policy)]
    report_path = tmp_path / "report.json"
    report_path.write_text(json.dumps(_report(*_passing_reports()[0]["results"])), encoding="utf-8")
    # File input.
    assert gate.main([str(report_path), *expected_args]) == 0
    output = json.loads(capsys.readouterr().out)
    assert output["ok"] is True
    assert output["decision"] == "pass"

    # Stdin list input with explicit expected policies.
    payload = {"kind": "List", "items": _passing_reports()}
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(payload)))
    assert gate.main(expected_args) == 0
    captured = capsys.readouterr()
    assert json.loads(captured.out)["ok"] is True
    assert captured.err == ""

    # Failing input exits 1 and reports blocking reasons on stderr.
    failing_path = tmp_path / "failing.json"
    failing_path.write_text(
        json.dumps(_report(_result("aida-pod-security-audit", result="fail"))),
        encoding="utf-8",
    )
    assert gate.main([str(failing_path), *expected_args]) == 1
    captured = capsys.readouterr()
    failed = json.loads(captured.out)
    assert failed["ok"] is False
    assert "promotion gate failed:" in captured.err
    assert "missing expected policies" in captured.err

    # Invalid exception file fails closed with exit 1 and structured output.
    bad_exceptions = tmp_path / "bad-exceptions.json"
    bad_exceptions.write_text(json.dumps({"exceptions": [{"owner": "x"}]}), encoding="utf-8")
    assert gate.main([str(report_path), *expected_args, "--exceptions", str(bad_exceptions)]) == 1
    captured = capsys.readouterr()
    invalid = json.loads(captured.out)
    assert invalid["ok"] is False
    assert "invalid exceptions" in invalid["blocking_reasons"][0]

    # Missing input file also fails closed.
    assert gate.main([str(tmp_path / "missing.json"), *expected_args]) == 1
    captured = capsys.readouterr()
    assert json.loads(captured.out)["blocking_reasons"]

    # Cluster mode lists only the selected namespace and never calls a mutator.
    calls: list[tuple[str, float]] = []

    def fake_list(namespace: str, *, timeout: float = 30.0) -> list[dict[str, Any]]:
        calls.append((namespace, timeout))
        return [_report(*_passing_reports()[0]["results"])]

    monkeypatch.setattr(gate, "list_cluster_policy_reports", fake_list)
    assert (
        gate.main(
            [
                "--from-cluster",
                "--namespace",
                "ai-devsecops-staging",
                "--timeout",
                "5",
                *expected_args,
            ]
        )
        == 0
    )
    assert calls == [("ai-devsecops-staging", 5.0)]
    captured = capsys.readouterr()
    assert json.loads(captured.out)["ok"] is True

    def failing_list(namespace: str, *, timeout: float = 30.0) -> list[dict[str, Any]]:
        raise gate.PolicyReportForwardError(f"cannot list PolicyReports in {namespace}")

    monkeypatch.setattr(gate, "list_cluster_policy_reports", failing_list)
    assert (
        gate.main(
            [
                "--from-cluster",
                "--namespace",
                "ai-devsecops-staging",
                *expected_args,
            ]
        )
        == 1
    )
    captured = capsys.readouterr()
    assert json.loads(captured.out)["ok"] is False
    assert "cannot read policy reports" in captured.err

    # Cluster input cannot be combined with positional files or multiple namespaces.
    monkeypatch.delenv("AIDA_NAMESPACE", raising=False)
    with pytest.raises(SystemExit) as raised:
        gate.main(["--from-cluster", "--namespace", "a", str(report_path)])
    assert raised.value.code == 2
    with pytest.raises(SystemExit) as raised:
        gate.main(["--from-cluster", "--namespace", "a", "--namespace", "b"])
    assert raised.value.code == 2
    with pytest.raises(SystemExit) as raised:
        gate.main(["--from-cluster"])
    assert raised.value.code == 2


def test_cli_rejects_invalid_arguments_and_honors_expiry_boundaries(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    with pytest.raises(SystemExit) as raised:
        gate.main(["--timeout", "0"])
    assert raised.value.code == 2
    with pytest.raises(SystemExit) as raised:
        gate.main(["--expected-policy", "!!bad"])
    assert raised.value.code == 2
    with pytest.raises(SystemExit) as raised:
        gate.main(["--namespace", "UPPER"])
    assert raised.value.code == 2

    # Today's expiry is inclusive; one day earlier is expired.
    reports, _, _ = gate.normalize_gate_documents(
        _report(
            _result("aida-pod-security-audit", result="warn"),
            _result("aida-workload-baseline-audit"),
        )
    )
    today_exception = gate.PolicyReportException(
        kind="PolicyReport",
        namespace="ai-devsecops-staging",
        report="aida-pod",
        policy="aida-pod-security-audit",
        rule="validation",
        owner="owner",
        reason="reason",
        ticket="T-1",
        expiry=date(2026, 12, 20),
    )
    assert (
        gate.evaluate_reports(
            reports,
            expected_policies=EXPECTED,
            exceptions=[today_exception],
            now=NOW,
        )["ok"]
        is True
    )
    yesterday_exception = replace(today_exception, expiry=date(2026, 12, 19))
    summary = gate.evaluate_reports(
        reports,
        expected_policies=EXPECTED,
        exceptions=[yesterday_exception],
        now=NOW,
    )
    assert summary["ok"] is False
    assert summary["expired_exceptions"][0]["expiry"] == "2026-12-19"

    # Repeated expected policies are deduplicated; stdin read errors fail closed.
    exception_path = _write_exceptions(tmp_path, [])
    monkeypatch.setattr("sys.stdin", io.StringIO(""))
    assert (
        gate.main(
            [
                "--expected-policy",
                "aida-pod-security-audit",
                "--expected-policy",
                "aida-pod-security-audit",
                "--exceptions",
                str(exception_path),
            ]
        )
        == 1
    )
    captured = capsys.readouterr()
    assert "cannot read policy reports" in captured.err

    # Expected policies are deduplicated in the summary.
    report_path = tmp_path / "report.json"
    report_path.write_text(json.dumps(_report(*_passing_reports()[0]["results"])), encoding="utf-8")
    dedup_args = [arg for policy in EXPECTED for arg in ("--expected-policy", policy)]
    assert gate.main([str(report_path), *dedup_args, *dedup_args]) == 0
    assert json.loads(capsys.readouterr().out)["expected_policies"] == EXPECTED

    # Normalization and evaluation with real clock still decide consistently.
    summary_now = gate.evaluate_reports(
        reports,
        expected_policies=EXPECTED,
        exceptions=[],
        now=datetime.now(UTC) + timedelta(days=1),
    )
    assert summary_now["ok"] is False
