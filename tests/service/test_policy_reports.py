"""Forwarding, tenant scoping, and dashboard tests for Kyverno PolicyReports."""

from __future__ import annotations

from typing import Any

from tests.service.conftest import ServiceContext


def _policy_report(
    *,
    name: str = "aida-pod",
    namespace: str = "ai-devsecops-staging",
    results: list[dict[str, Any]] | None = None,
    scope_name: str = "aida-good",
) -> dict[str, Any]:
    return {
        "api_version": "wgpolicyk8s.io/v1alpha2",
        "kind": "PolicyReport",
        "name": name,
        "namespace": namespace,
        "scope": {
            "api_version": "v1",
            "kind": "Pod",
            "name": scope_name,
            "namespace": namespace,
        },
        "results": results
        if results is not None
        else [
            {
                "policy": "aida-image-provenance",
                "rule": "aida-image-provenance",
                "result": "pass",
                "severity": "critical",
                "message": "verified",
            },
            {
                "policy": "aida-pod-security",
                "rule": "validation",
                "result": "pass",
                "severity": "high",
                "message": "restricted pod security",
            },
        ],
    }


def _cluster_report(
    *,
    name: str = "aida-cluster",
    results: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    return {
        "api_version": "wgpolicyk8s.io/v1alpha2",
        "kind": "ClusterPolicyReport",
        "name": name,
        "namespace": None,
        "scope": {
            "api_version": "v1",
            "kind": "Namespace",
            "name": "ai-devsecops-staging",
            "namespace": None,
        },
        "results": results
        if results is not None
        else [
            {
                "policy": "aida-image-provenance",
                "rule": "aida-image-provenance",
                "result": "error",
                "severity": "critical",
                "message": "registry lookup failed",
            }
        ],
    }


async def test_policy_report_ingest_rbac_and_tenant_isolation(service: ServiceContext) -> None:
    url = f"/api/v1/tenants/{service.tenant}/policy-reports"
    payload = {"reports": [_policy_report()]}

    # Developers and reviewers can read reports but cannot ingest them.
    for subject in ("dev-user", "reviewer-user"):
        denied = await service.client.post(
            f"{url}/ingest",
            json=payload,
            headers=service.headers(subject),
        )
        assert denied.status_code == 403

    created = await service.client.post(
        f"{url}/ingest",
        json=payload,
        headers=service.headers("security-user"),
    )
    assert created.status_code == 200, created.text
    body = created.json()
    assert body["received"] == 1
    assert body["created"] == 1
    assert body["updated"] == 0
    assert body["unchanged"] == 0
    report = body["reports"][0]["report"]
    assert body["reports"][0]["outcome"] == "created"
    assert report["kind"] == "PolicyReport"
    assert report["namespace"] == "ai-devsecops-staging"
    assert report["received_by"] == "security-user"
    assert report["counts"] == {
        "passed": 2,
        "failed": 0,
        "warned": 0,
        "errored": 0,
        "skipped": 0,
        "total": 2,
    }
    assert report["scope"] == {
        "api_version": "v1",
        "kind": "Pod",
        "name": "aida-good",
        "namespace": "ai-devsecops-staging",
    }

    # Administrators can ingest too.
    admin = await service.client.post(
        f"{url}/ingest",
        json={"reports": [_cluster_report()]},
        headers=service.headers("admin-user"),
    )
    assert admin.status_code == 200, admin.text
    assert admin.json()["reports"][0]["report"]["namespace"] is None

    listed = await service.client.get(url, headers=service.headers("dev-user"))
    assert listed.status_code == 200
    assert listed.json()["total"] == 2

    filtered = await service.client.get(
        url,
        params={"kind": "PolicyReport", "namespace": "ai-devsecops-staging"},
        headers=service.headers("reviewer-user"),
    )
    assert filtered.status_code == 200
    assert [item["name"] for item in filtered.json()["items"]] == ["aida-pod"]

    detail = await service.client.get(
        f"{url}/{report['id']}",
        headers=service.headers("dev-user"),
    )
    assert detail.status_code == 200
    assert detail.json()["results"][0]["policy"] == "aida-image-provenance"

    # Non-members never see another tenant's reports or reports by id.
    cross_list = await service.client.get(
        f"/api/v1/tenants/{service.other_tenant}/policy-reports",
        headers=service.headers("dev-user"),
    )
    assert cross_list.status_code == 404
    cross_detail = await service.client.get(
        f"/api/v1/tenants/{service.other_tenant}/policy-reports/{report['id']}",
        headers=service.headers("other-admin"),
    )
    assert cross_detail.status_code == 404
    other_tenant_write = await service.client.post(
        f"/api/v1/tenants/{service.other_tenant}/policy-reports/ingest",
        json=payload,
        headers=service.headers("security-user"),
    )
    assert other_tenant_write.status_code == 404


async def test_policy_report_ingest_is_idempotent_and_updates_changed_reports(
    service: ServiceContext,
) -> None:
    url = f"/api/v1/tenants/{service.tenant}/policy-reports/ingest"
    headers = service.headers("security-user")
    payload = {"reports": [_policy_report()]}

    first = (await service.client.post(url, json=payload, headers=headers)).json()
    digest = first["reports"][0]["report"]["report_digest"]

    repeated = await service.client.post(url, json=payload, headers=headers)
    assert repeated.status_code == 200
    repeated_body = repeated.json()
    assert repeated_body["created"] == 0
    assert repeated_body["updated"] == 0
    assert repeated_body["unchanged"] == 1
    assert repeated_body["reports"][0]["outcome"] == "unchanged"
    assert repeated_body["reports"][0]["report"]["report_digest"] == digest

    changed_report = _policy_report(
        results=[
            {
                "policy": "aida-pod-security",
                "rule": "validation",
                "result": "fail",
                "severity": "high",
                "message": "privileged container",
            }
        ]
    )
    updated = await service.client.post(
        url,
        json={"reports": [changed_report]},
        headers=service.headers("admin-user"),
    )
    assert updated.status_code == 200
    updated_body = updated.json()
    assert updated_body["created"] == 0
    assert updated_body["updated"] == 1
    assert updated_body["unchanged"] == 0
    updated_report = updated_body["reports"][0]["report"]
    assert updated_report["report_digest"] != digest
    assert updated_report["received_by"] == "admin-user"
    assert updated_report["counts"]["failed"] == 1

    listed = await service.client.get(
        f"/api/v1/tenants/{service.tenant}/policy-reports",
        headers=service.headers("dev-user"),
    )
    assert listed.json()["total"] == 1


async def test_policy_report_validation_and_sanitization(service: ServiceContext) -> None:
    url = f"/api/v1/tenants/{service.tenant}/policy-reports/ingest"
    headers = service.headers("security-user")

    report_with_controls = _policy_report(
        results=[
            {
                "policy": "aida-image-reference",
                "rule": "validation",
                "result": "fail",
                "severity": "high",
                "message": "bad\u0000 image\n\t<tag>",
            }
        ]
    )
    response = await service.client.post(
        url,
        json={"reports": [report_with_controls]},
        headers=headers,
    )
    assert response.status_code == 200, response.text
    stored = response.json()["reports"][0]["report"]
    detail = await service.client.get(
        f"/api/v1/tenants/{service.tenant}/policy-reports/{stored['id']}",
        headers=headers,
    )
    assert detail.status_code == 200
    message = detail.json()["results"][0]["message"]
    assert "\x00" not in message
    assert "\n" not in message
    assert "\t" not in message
    assert message == "bad image <tag>"

    invalid_payloads: list[dict[str, Any]] = [
        {"reports": []},
        {"reports": [{**_policy_report(), "kind": "ConfigMap"}]},
        {"reports": [{**_policy_report(), "api_version": "v1"}]},
        {"reports": [{k: v for k, v in _policy_report().items() if k != "namespace"}]},
        {
            "reports": [
                {
                    **_cluster_report(),
                    "namespace": "ai-devsecops-staging",
                }
            ]
        },
        {"reports": [{**_policy_report(), "unexpected": "field"}]},
        {
            "reports": [
                _policy_report(
                    results=[
                        {
                            "policy": "aida-pod-security",
                            "rule": "validation",
                            "result": "maybe",
                        }
                    ]
                )
            ]
        },
    ]
    for invalid in invalid_payloads:
        rejected = await service.client.post(url, json=invalid, headers=headers)
        assert rejected.status_code == 422, rejected.text


async def test_policy_report_dashboard_aggregation_and_page(service: ServiceContext) -> None:
    url = f"/api/v1/tenants/{service.tenant}/policy-reports/ingest"
    headers = service.headers("security-user")
    payload = {
        "reports": [
            _policy_report(
                name="good",
                results=[
                    {
                        "policy": "aida-pod-security",
                        "rule": "validation",
                        "result": "pass",
                    }
                ],
            ),
            _policy_report(
                name="privileged",
                results=[
                    {
                        "policy": "aida-pod-security",
                        "rule": "validation",
                        "result": "fail",
                        "severity": "high",
                        "message": "<script>alert(1)</script> privileged",
                    },
                    {
                        "policy": "aida-workload-baseline",
                        "rule": "validation",
                        "result": "warn",
                        "message": "missing owner label",
                    },
                ],
                scope_name="aida-privileged",
            ),
            _policy_report(
                name="dev-pod",
                namespace="ai-devsecops-dev",
                results=[
                    {
                        "policy": "aida-image-provenance",
                        "rule": "aida-image-provenance",
                        "result": "error",
                        "message": "registry unavailable",
                    }
                ],
            ),
            _cluster_report(),
        ]
    }
    ingested = await service.client.post(url, json=payload, headers=headers)
    assert ingested.status_code == 200, ingested.text

    dashboard = await service.client.get(
        f"/api/v1/tenants/{service.tenant}/dashboard",
        headers=service.headers("dev-user"),
    )
    assert dashboard.status_code == 200, dashboard.text
    summary = dashboard.json()["policy_reports"]
    assert summary["total_reports"] == 4
    assert summary["compliant_reports"] == 1
    assert summary["failing_reports"] == 1
    assert summary["error_reports"] == 2
    assert summary["failed_checks"] == 1
    assert summary["warned_checks"] == 1
    assert summary["errored_checks"] == 2
    assert [item["result"] for item in summary["violations"]] == [
        "error",
        "error",
        "fail",
        "warn",
    ]
    assert summary["violations"][0]["policy"] == "aida-image-provenance"
    by_namespace = {item["namespace"]: item for item in summary["namespaces"]}
    assert by_namespace[None]["reports"] == 1
    assert by_namespace["ai-devsecops-staging"]["reports"] == 2
    assert by_namespace["ai-devsecops-staging"]["failing_reports"] == 1
    assert by_namespace["ai-devsecops-dev"]["errored_checks"] == 1

    page = await service.client.get(
        f"/dashboard/{service.tenant}",
        headers=service.headers("dev-user"),
    )
    assert page.status_code == 200
    assert "Kyverno policy reports" in page.text
    assert "Open policy violations" in page.text
    assert "ai-devsecops-dev" in page.text
    assert "registry unavailable" in page.text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page.text
    assert "<script>alert(1)</script>" not in page.text

    # The other tenant's dashboard is unaffected by this tenant's reports.
    other = await service.client.get(
        f"/api/v1/tenants/{service.other_tenant}/dashboard",
        headers=service.headers("other-admin"),
    )
    assert other.status_code == 200
    assert other.json()["policy_reports"]["total_reports"] == 0
