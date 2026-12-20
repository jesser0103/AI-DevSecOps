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


class _FakeResponse:
    def __init__(self, payload: Any) -> None:
        raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
        self._raw = raw

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *args: object) -> None:
        return None

    def read(self, size: int = -1) -> bytes:
        if size < 0:
            return self._raw
        return self._raw[:size]


def test_list_cluster_policy_reports_uses_service_account_and_paginates(
    tmp_path: Path,
) -> None:
    token_file = tmp_path / "token"
    token_file.write_text("cluster-token-value\n", encoding="utf-8")
    first_page = {
        "apiVersion": "wgpolicyk8s.io/v1alpha2",
        "kind": "PolicyReportList",
        "metadata": {"continue": "next-page"},
        "items": [_k8s_report()],
    }
    second_page = {
        "apiVersion": "wgpolicyk8s.io/v1alpha2",
        "kind": "PolicyReportList",
        "metadata": {},
        "items": [_k8s_report(metadata={"name": "second", "namespace": "ai-devsecops-staging"})],
    }
    calls: list[dict[str, Any]] = []
    context = object()

    def opener(request: Any, *, timeout: float, context: Any) -> _FakeResponse:
        calls.append(
            {
                "url": request.full_url,
                "authorization": request.get_header("Authorization"),
                "timeout": timeout,
                "context": context,
            }
        )
        return _FakeResponse(first_page if len(calls) == 1 else second_page)

    items = forwarder.list_cluster_policy_reports(
        "ai-devsecops-staging",
        api_url="https://kubernetes.default.svc:443/",
        token_file=token_file,
        timeout=7.5,
        opener=opener,
        ssl_context=context,
    )

    assert [item["metadata"]["name"] for item in items] == ["aida-pod", "second"]
    assert calls[0]["url"] == (
        "https://kubernetes.default.svc:443/apis/wgpolicyk8s.io/v1alpha2/namespaces/"
        "ai-devsecops-staging/policyreports?limit=500"
    )
    assert calls[1]["url"].endswith("?limit=500&continue=next-page")
    assert calls[0]["authorization"] == "Bearer cluster-token-value"
    assert calls[0]["timeout"] == 7.5
    assert calls[0]["context"] is context


def test_list_cluster_policy_reports_fails_closed_without_leaking_token(
    tmp_path: Path,
) -> None:
    with pytest.raises(forwarder.PolicyReportForwardError, match="token"):
        forwarder.list_cluster_policy_reports(
            "ai-devsecops-staging",
            api_url="https://kubernetes.default.svc",
            token_file=tmp_path / "missing-token",
            ssl_context=object(),  # type: ignore[arg-type]
        )

    token_file = tmp_path / "token"
    token_file.write_text("cluster-token-value", encoding="utf-8")
    with pytest.raises(forwarder.PolicyReportForwardError, match="https"):
        forwarder.list_cluster_policy_reports(
            "ai-devsecops-staging",
            api_url="http://kubernetes.default.svc",
            token_file=token_file,
            ssl_context=object(),  # type: ignore[arg-type]
        )

    def unauthorized(request: Any, *, timeout: float, context: Any) -> _FakeResponse:
        raise urllib.error.HTTPError(
            request.full_url,
            401,
            "Unauthorized",
            hdrs=None,
            fp=io.BytesIO(b'{"message":"invalid bearer token"}'),
        )

    with pytest.raises(forwarder.PolicyReportForwardError) as raised:
        forwarder.list_cluster_policy_reports(
            "ai-devsecops-staging",
            api_url="https://kubernetes.default.svc",
            token_file=token_file,
            opener=unauthorized,
            ssl_context=object(),  # type: ignore[arg-type]
        )
    assert "HTTP 401" in str(raised.value)
    assert "cluster-token-value" not in str(raised.value)
    assert "invalid bearer token" not in str(raised.value)

    def invalid_json(request: Any, *, timeout: float, context: Any) -> _FakeResponse:
        return _FakeResponse(b"not-json")

    with pytest.raises(forwarder.PolicyReportForwardError, match="invalid JSON"):
        forwarder.list_cluster_policy_reports(
            "ai-devsecops-staging",
            api_url="https://kubernetes.default.svc",
            token_file=token_file,
            opener=invalid_json,
            ssl_context=object(),  # type: ignore[arg-type]
        )

    with pytest.raises(forwarder.PolicyReportFormatError):
        forwarder.list_cluster_policy_reports(
            "Invalid_Namespace",
            api_url="https://kubernetes.default.svc",
            token_file=token_file,
            opener=invalid_json,
            ssl_context=object(),  # type: ignore[arg-type]
        )


def test_cli_from_cluster_strict_forwards_and_reruns_idempotently(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    listed: list[str] = []

    def fake_list(namespace: str, *, timeout: float) -> list[Any]:
        listed.append(namespace)
        assert timeout == 30.0
        return [_k8s_report()]

    outcomes = iter(
        [
            {"received": 1, "created": 1, "updated": 0, "unchanged": 0},
            {"received": 1, "created": 0, "updated": 0, "unchanged": 1},
        ]
    )
    posted: list[dict[str, Any]] = []

    def fake_post_batch(**kwargs: Any) -> dict[str, Any]:
        posted.append(kwargs)
        return next(outcomes)

    monkeypatch.setattr(forwarder, "list_cluster_policy_reports", fake_list)
    monkeypatch.setattr(forwarder, "post_batch", fake_post_batch)
    monkeypatch.setenv("AIDA_NAMESPACE", "ai-devsecops-staging")

    argv = [
        "--from-cluster",
        "--strict",
        "--tenant",
        "demo",
        "--token",
        "cluster-api-token",
    ]
    assert forwarder.main(argv) == 0
    first = capsys.readouterr()
    assert json.loads(first.out) == {
        "created": 1,
        "dry_run": False,
        "forwarded": 1,
        "loaded": 1,
        "skipped": 0,
        "unchanged": 0,
        "updated": 0,
    }
    assert "cluster-api-token" not in first.out + first.err

    assert forwarder.main(argv) == 0
    second = capsys.readouterr()
    assert json.loads(second.out)["unchanged"] == 1
    assert listed == ["ai-devsecops-staging", "ai-devsecops-staging"]
    assert [call["reports"][0]["name"] for call in posted] == ["aida-pod", "aida-pod"]
    assert posted[0]["url"].endswith("/api/v1/tenants/demo/policy-reports/ingest")
    assert posted[0]["token"] == "cluster-api-token"


def test_cli_from_cluster_strict_fails_on_malformed_report_without_forwarding(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def fake_list(namespace: str, *, timeout: float) -> list[Any]:
        return [
            _k8s_report(),
            _k8s_report(metadata={"name": "bad name!", "namespace": "ai-devsecops-staging"}),
        ]

    def fail_post(**kwargs: Any) -> dict[str, Any]:
        raise AssertionError("malformed reports must not be forwarded in strict mode")

    monkeypatch.setattr(forwarder, "list_cluster_policy_reports", fake_list)
    monkeypatch.setattr(forwarder, "post_batch", fail_post)

    code = forwarder.main(
        [
            "--from-cluster",
            "--strict",
            "--namespace",
            "ai-devsecops-staging",
            "--tenant",
            "demo",
            "--token",
            "cluster-api-token",
        ]
    )
    captured = capsys.readouterr()
    assert code == 1
    summary = json.loads(captured.out)
    assert summary["failed"] is True
    assert summary["loaded"] == 1
    assert summary["skipped"] == 1
    assert summary["forwarded"] == 0
    assert "skipped document[1]" in captured.err
    assert "cluster-api-token" not in captured.out + captured.err


def test_cli_from_cluster_fails_when_kubernetes_api_is_unavailable(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def unavailable(namespace: str, *, timeout: float) -> list[Any]:
        raise forwarder.PolicyReportForwardError("cannot reach Kubernetes API: timed out")

    monkeypatch.setattr(forwarder, "list_cluster_policy_reports", unavailable)

    code = forwarder.main(
        [
            "--from-cluster",
            "--namespace",
            "ai-devsecops-staging",
            "--tenant",
            "demo",
            "--token",
            "cluster-api-token",
        ]
    )
    captured = capsys.readouterr()
    assert code == 1
    assert "cannot reach Kubernetes API" in captured.err
    assert "cluster-api-token" not in captured.out + captured.err


def test_cli_from_cluster_requires_one_namespace_and_no_file_inputs(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    with pytest.raises(SystemExit) as multiple:
        forwarder.main(
            [
                "--from-cluster",
                "--namespace",
                "one",
                "--namespace",
                "two",
                "--tenant",
                "demo",
                "--token",
                "token",
            ]
        )
    assert multiple.value.code == 2

    with pytest.raises(SystemExit) as mixed:
        forwarder.main(
            [
                "--from-cluster",
                "--tenant",
                "demo",
                "--token",
                "token",
                str(tmp_path / "reports.json"),
            ]
        )
    assert mixed.value.code == 2

    monkeypatch.setattr(forwarder, "SERVICE_ACCOUNT_DIR", tmp_path)
    monkeypatch.delenv("AIDA_NAMESPACE", raising=False)
    code = forwarder.main(["--from-cluster", "--tenant", "demo", "--token", "cluster-api-token"])
    captured = capsys.readouterr()
    assert code == 1
    assert "namespace is required" in captured.err
    assert "cluster-api-token" not in captured.out + captured.err


def test_kubernetes_api_url_from_service_environment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("KUBERNETES_SERVICE_HOST", "fd00::1")
    monkeypatch.setenv("KUBERNETES_SERVICE_PORT_HTTPS", "6443")
    assert forwarder._kubernetes_api_url() == "https://[fd00::1]:6443"

    monkeypatch.delenv("KUBERNETES_SERVICE_HOST", raising=False)
    with pytest.raises(forwarder.PolicyReportForwardError, match="KUBERNETES_SERVICE_HOST"):
        forwarder._kubernetes_api_url()
