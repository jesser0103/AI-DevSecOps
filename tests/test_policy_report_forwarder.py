"""Tests for the Kyverno PolicyReport forwarding script."""

from __future__ import annotations

import io
import json
import urllib.error
from pathlib import Path
from typing import Any, Self

import pytest

from scripts import forward_policy_reports as forwarder


def _k8s_report(**overrides: Any) -> dict[str, Any]:
    report: dict[str, Any] = {
        "apiVersion": "wgpolicyk8s.io/v1alpha2",
        "kind": "PolicyReport",
        "metadata": {
            "name": "aida-pod",
            "namespace": "ai-devsecops-staging",
            "labels": {"app.kubernetes.io/part-of": "ai-devsecops"},
        },
        "scope": {
            "apiVersion": "v1",
            "kind": "Pod",
            "name": "aida-good",
            "namespace": "ai-devsecops-staging",
        },
        "summary": {"pass": 1, "fail": 0, "warn": 0, "error": 0, "skip": 0},
        "results": [
            {
                "policy": "aida-pod-security",
                "rule": "validation",
                "result": "pass",
                "message": "  ok\u0000\n report  ",
                "severity": "high",
                "category": "Pod Security",
                "properties": {"secret": "never forwarded"},
            }
        ],
    }
    report.update(overrides)
    return report


def test_normalize_report_drops_unbounded_fields_and_sanitizes_text() -> None:
    normalized = forwarder.normalize_report(_k8s_report())

    assert normalized == {
        "api_version": "wgpolicyk8s.io/v1alpha2",
        "kind": "PolicyReport",
        "name": "aida-pod",
        "namespace": "ai-devsecops-staging",
        "scope": {
            "api_version": "v1",
            "kind": "Pod",
            "name": "aida-good",
            "namespace": "ai-devsecops-staging",
        },
        "results": [
            {
                "policy": "aida-pod-security",
                "rule": "validation",
                "result": "pass",
                "severity": "high",
                "message": "ok report",
            }
        ],
    }
    serialized = json.dumps(normalized)
    assert "never forwarded" not in serialized
    assert "labels" not in serialized


def test_normalize_report_cluster_scope_and_validation_errors() -> None:
    cluster = _k8s_report(
        kind="ClusterPolicyReport",
        metadata={"name": "cluster-report"},
    )
    normalized = forwarder.normalize_report(cluster)
    assert normalized["kind"] == "ClusterPolicyReport"
    assert normalized["namespace"] is None

    with pytest.raises(forwarder.PolicyReportFormatError):
        forwarder.normalize_report(_k8s_report(kind="ConfigMap"))
    with pytest.raises(forwarder.PolicyReportFormatError):
        forwarder.normalize_report(_k8s_report(metadata={"name": "missing-namespace"}))
    with pytest.raises(forwarder.PolicyReportFormatError):
        forwarder.normalize_report(
            _k8s_report(
                results=[
                    {
                        "policy": "aida-pod-security",
                        "result": "maybe",
                    }
                ]
            )
        )
    with pytest.raises(forwarder.PolicyReportFormatError):
        forwarder.normalize_report(
            _k8s_report(
                metadata={"name": "valid", "namespace": "valid"},
                results=[
                    {
                        "policy": policy,
                        "result": "pass",
                    }
                    for policy in ["aida-pod-security"] * 501
                ],
            )
        )


def test_normalize_documents_handles_lists_filters_and_duplicates() -> None:
    good = _k8s_report()
    dev = _k8s_report(
        metadata={"name": "dev-pod", "namespace": "ai-devsecops-dev"},
    )
    duplicate = _k8s_report()
    invalid = _k8s_report(metadata={"name": "Invalid_Name", "namespace": "ai-devsecops-staging"})
    payload = {
        "apiVersion": "v1",
        "kind": "List",
        "items": [good, dev, duplicate, invalid, {"kind": "Service"}],
    }

    reports, skipped = forwarder.normalize_documents(payload)
    assert len(reports) == 2
    assert len(skipped) == 3
    assert [report["name"] for report in reports] == ["aida-pod", "dev-pod"]

    filtered, filtered_skipped = forwarder.normalize_documents(
        payload,
        namespaces=frozenset({"ai-devsecops-staging"}),
    )
    assert [report["name"] for report in filtered] == ["aida-pod"]
    assert len(filtered_skipped) == 4

    bare, bare_skipped = forwarder.normalize_documents(_k8s_report())
    assert len(bare) == 1
    assert bare_skipped == []


def test_chunked_enforces_the_batch_size() -> None:
    reports = [{"name": f"report-{index}"} for index in range(205)]
    batches = list(forwarder.chunked(reports))
    assert [len(batch) for batch in batches] == [100, 100, 5]
    assert batches[0][0]["name"] == "report-0"
    assert batches[-1][-1]["name"] == "report-204"


def test_cli_dry_run_and_forward_without_leaking_content(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    path = tmp_path / "reports.json"
    path.write_text(
        json.dumps(
            {
                "kind": "List",
                "items": [
                    _k8s_report(),
                    _k8s_report(
                        metadata={
                            "name": "bad name!",
                            "namespace": "ai-devsecops-staging",
                        }
                    ),
                ],
            }
        ),
        encoding="utf-8",
    )

    assert forwarder.main(["--dry-run", "--tenant", "demo", str(path)]) == 0
    dry = json.loads(capsys.readouterr().out)
    assert dry == {
        "created": 0,
        "dry_run": True,
        "forwarded": 0,
        "loaded": 1,
        "skipped": 1,
        "unchanged": 0,
        "updated": 0,
    }

    calls: list[dict[str, Any]] = []

    def fake_post_batch(**kwargs: Any) -> dict[str, Any]:
        calls.append(kwargs)
        return {"received": 1, "created": 1, "updated": 0, "unchanged": 0}

    monkeypatch.setattr(forwarder, "post_batch", fake_post_batch)
    assert (
        forwarder.main(
            [
                "--api-url",
                "http://service:8080/",
                "--tenant",
                "team/demo",
                "--token",
                "super-secret-token",
                str(path),
            ]
        )
        == 0
    )
    captured = capsys.readouterr()
    summary = json.loads(captured.out)
    assert summary["forwarded"] == 1
    assert summary["created"] == 1
    assert summary["skipped"] == 1
    assert "super-secret-token" not in captured.out
    assert "super-secret-token" not in captured.err
    assert "never forwarded" not in captured.out
    assert "bad name!" not in captured.err

    assert len(calls) == 1
    assert calls[0]["url"] == (
        "http://service:8080/api/v1/tenants/team%2Fdemo/policy-reports/ingest"
    )
    assert calls[0]["token"] == "super-secret-token"
    assert calls[0]["reports"][0]["name"] == "aida-pod"


def test_cli_requires_tenant_and_token(tmp_path: Path) -> None:
    path = tmp_path / "reports.json"
    path.write_text(json.dumps(_k8s_report()), encoding="utf-8")

    with pytest.raises(SystemExit) as missing_tenant:
        forwarder.main([str(path)])
    assert missing_tenant.value.code == 2

    with pytest.raises(SystemExit) as missing_token:
        forwarder.main(["--tenant", "demo", str(path)])
    assert missing_token.value.code == 2


def test_post_batch_reports_http_errors_without_credentials() -> None:
    error_body = io.BytesIO(json.dumps({"detail": "Policy report not found"}).encode())

    def failing_opener(request: Any, timeout: float) -> Any:
        assert request.full_url == "http://service/api"
        assert request.get_header("Authorization") == "Bearer top-secret"
        raise urllib.error.HTTPError(
            request.full_url,
            403,
            "Forbidden",
            hdrs=None,
            fp=error_body,
        )

    with pytest.raises(forwarder.PolicyReportForwardError) as raised:
        forwarder.post_batch(
            url="http://service/api",
            token="top-secret",
            reports=[{"name": "report"}],
            opener=failing_opener,
        )
    assert "HTTP 403" in str(raised.value)
    assert "Policy report not found" in str(raised.value)
    assert "top-secret" not in str(raised.value)


def test_post_batch_parses_response() -> None:
    class FakeResponse:
        def __enter__(self) -> Self:
            return self

        def __exit__(self, *args: object) -> None:
            return None

        def read(self) -> bytes:
            return json.dumps({"received": 1, "created": 1}).encode()

    seen: dict[str, Any] = {}

    def opener(request: Any, timeout: float) -> FakeResponse:
        seen["body"] = json.loads(request.data.decode("utf-8"))
        seen["timeout"] = timeout
        return FakeResponse()

    result = forwarder.post_batch(
        url="http://service/api",
        token="token",
        reports=[{"name": "report"}],
        timeout=5.0,
        opener=opener,
    )
    assert result == {"received": 1, "created": 1}
    assert seen == {"body": {"reports": [{"name": "report"}]}, "timeout": 5.0}
