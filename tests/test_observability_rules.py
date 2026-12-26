"""Contract tests for Phase 6 observability rules, runbooks, and scrape examples."""

from __future__ import annotations

from collections.abc import Callable
from copy import deepcopy
from pathlib import Path
from typing import Any

import pytest
import yaml

from scripts import validate_manifests as validator

REPO = Path(__file__).resolve().parents[1]
OBSERVABILITY = REPO / "deploy" / "observability"
RULES_PATH = OBSERVABILITY / "rules" / "aida-alerts.yaml"
TESTS_PATH = OBSERVABILITY / "tests" / "aida-alerts.test.yaml"
SCRAPE_PATH = OBSERVABILITY / "scrape" / "prometheus.yml"
OPERATIONS_PATH = REPO / "docs" / "phase6-operations.md"
BASE_DIR = REPO / "deploy" / "kubernetes" / "base"
README_PATH = OBSERVABILITY / "README.md"


def _documents(path: Path) -> list[validator.Document]:
    documents: list[validator.Document] = []
    for value in yaml.safe_load_all(path.read_text(encoding="utf-8")):
        if isinstance(value, dict) and value:
            documents.append(validator.Document(str(path), value))
    return documents


def _fixture() -> tuple[list[validator.Document], list[validator.Document], str]:
    return (
        _documents(RULES_PATH),
        _documents(SCRAPE_PATH),
        OPERATIONS_PATH.read_text(encoding="utf-8"),
    )


def _rules_document(rules: list[validator.Document]) -> dict[str, Any]:
    return rules[0].value


def _rule(rules: list[validator.Document], alert: str) -> dict[str, Any]:
    for group in _rules_document(rules)["groups"]:
        for rule in group["rules"]:
            if rule["alert"] == alert:
                return rule
    raise AssertionError(f"missing rule {alert}")


def _scrape_job(scrape: list[validator.Document], job_name: str) -> dict[str, Any]:
    for job in scrape[0].value["scrape_configs"]:
        if job["job_name"] == job_name:
            return job
    raise AssertionError(f"missing scrape job {job_name}")


def _worker_documents() -> list[validator.Document]:
    return [
        *_documents(BASE_DIR / "worker-metrics-service.yaml"),
        *_documents(BASE_DIR / "networkpolicy-worker-ingress.yaml"),
    ]


def _set_rule_annotation(alert: str, key: str, value: str) -> Callable[..., None]:
    def mutate(rules: list[validator.Document]) -> None:
        _rule(rules, alert)["annotations"][key] = value

    return mutate


def _drop_rule(alert: str) -> Callable[..., None]:
    def mutate(rules: list[validator.Document]) -> None:
        for group in _rules_document(rules)["groups"]:
            group["rules"] = [rule for rule in group["rules"] if rule["alert"] != alert]

    return mutate


def _set_rule_label(alert: str, key: str, value: str) -> Callable[..., None]:
    def mutate(rules: list[validator.Document]) -> None:
        _rule(rules, alert)["labels"][key] = value

    return mutate


def _mutate_authorization(key: str, value: Any) -> Callable[..., None]:
    def mutate(scrape: list[validator.Document]) -> None:
        _scrape_job(scrape, "security-api")["authorization"][key] = value

    return mutate


def _set_worker_field(key: str, value: Any) -> Callable[..., None]:
    def mutate(scrape: list[validator.Document]) -> None:
        _scrape_job(scrape, "security-worker")[key] = value

    return mutate


def test_observability_contract_passes_for_shipped_files() -> None:
    rules, scrape, operations = _fixture()
    validator.validate_observability(rules, scrape, operations)


def test_shipped_alert_catalogue_covers_every_required_family() -> None:
    rules, _, _ = _fixture()
    alerts = {
        rule["alert"] for group in _rules_document(rules)["groups"] for rule in group["rules"]
    }
    assert alerts == set(validator.OBSERVABILITY_ALERTS)
    assert len(alerts) == 31


def test_alert_annotations_are_static_and_contain_no_secret_material() -> None:
    rules, _, _ = _fixture()
    for group in _rules_document(rules)["groups"]:
        for rule in group["rules"]:
            assert "{{" not in rule["expr"]
            for key, value in rule["annotations"].items():
                assert isinstance(value, str)
                assert "{{" not in value
                assert "$" not in value
                assert "Bearer " not in value
                assert "AIDA_API_TOKEN" not in value
                assert "SECURITY_SERVICE_JWT_SECRET" not in value
                assert "Authorization:" not in value
                assert key in {"summary", "description", "runbook_url"}


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (_drop_rule("AidaApiUnavailable"), "alert catalogue is incomplete"),
        (
            _set_rule_annotation(
                "AidaApiHigh5xxRatio",
                "summary",
                "{{ $labels.instance }} {{ $labels.route }} failed",
            ),
            "templating or secret markers",
        ),
        (
            _set_rule_annotation(
                "AidaApiHighLatency",
                "description",
                "Bearer abcdef0123456789",
            ),
            "templating or secret markers",
        ),
        (
            _set_rule_annotation(
                "AidaArtifactDigestMismatches",
                "runbook_url",
                "https://example.invalid/runbook",
            ),
            "runbook_url must be",
        ),
        (
            _set_rule_annotation(
                "AidaKyvernoEnforcedPolicyFailure",
                "description",
                "Forwarder secret AIDA_API_TOKEN must not appear",
            ),
            "templating or secret markers",
        ),
        (
            _set_rule_label("AidaPostgresBackupStale", "severity", "warning"),
            "labels do not match the alert catalogue",
        ),
        (
            _set_rule_label("AidaWorkerUnavailable", "runbook", "api-unavailable"),
            "labels do not match the alert catalogue",
        ),
    ],
)
def test_observability_rejects_unsafe_or_incomplete_rules(
    mutate: Callable[..., None],
    message: str,
) -> None:
    rules, scrape, operations = _fixture()
    mutate(rules)
    with pytest.raises(validator.ManifestError, match=message):
        validator.validate_observability(rules, scrape, operations)


def test_observability_uses_cronjob_creation_time_as_freshness_fallback() -> None:
    rules, _, _ = _fixture()
    expected = {
        "AidaPostgresBackupJobFailed",
        "AidaPostgresBackupStale",
        "AidaOffsiteBackupJobFailed",
        "AidaOffsiteBackupStale",
        "AidaRestoreDrillJobFailed",
        "AidaRestoreDrillStale",
        "AidaArtifactRetentionJobFailed",
        "AidaArtifactRetentionStale",
        "AidaPolicyReportForwarderJobFailed",
        "AidaPolicyReportForwarderStale",
    }
    fallback_rules = set()
    for group in _rules_document(rules)["groups"]:
        for rule in group["rules"]:
            expression = rule.get("expr", "")
            assert "0 * kube_cronjob_created" not in expression
            if "kube_cronjob_created" in expression:
                fallback_rules.add(rule["alert"])
    assert fallback_rules == expected


def test_observability_rejects_raw_report_reference_in_expression() -> None:
    rules, scrape, operations = _fixture()
    _rule(rules, "AidaKyvernoUnexpectedAdmissionDenial")["expr"] += " + rawpolicyreport"
    with pytest.raises(validator.ManifestError, match="sensitive or raw-report"):
        validator.validate_observability(rules, scrape, operations)


def test_observability_rejects_missing_runbook_anchor_and_field() -> None:
    rules, scrape, operations = _fixture()
    with pytest.raises(validator.ManifestError, match="expected one runbook anchor"):
        validator.validate_observability(
            rules,
            scrape,
            operations.replace('<a id="runbook-api-unavailable"></a>', ""),
        )

    rules, scrape, operations = _fixture()
    # Replace the bold marker itself rather than its prose so the field check fails.
    broken = operations.replace(
        '<a id="runbook-api-unavailable"></a>\n'
        "### Runbook: API metrics target unavailable (`AidaApiUnavailable`)\n\n"
        "- **Symptom:**",
        '<a id="runbook-api-unavailable"></a>\n'
        "### Runbook: API metrics target unavailable (`AidaApiUnavailable`)\n\n"
        "- Symptom:",
        1,
    )
    assert broken != operations
    with pytest.raises(validator.ManifestError, match="missing \\*\\*Symptom:\\*\\*"):
        validator.validate_observability(rules, scrape, broken)


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (
            _mutate_authorization("credentials", "plaintext-token"),
            "credentials_file bearer auth",
        ),
        (
            _mutate_authorization(
                "credentials_file",
                "/etc/prometheus/token",
            ),
            "mounted credentials_file bearer auth",
        ),
        (
            _mutate_authorization("type", "Basic"),
            "mounted credentials_file bearer auth",
        ),
        (
            _set_worker_field("authorization", {"type": "Bearer"}),
            "security-worker endpoint has no authorization",
        ),
        (
            _set_worker_field("basic_auth", {"username": "user"}),
            "security-worker endpoint has no basic_auth",
        ),
        (
            _set_worker_field(
                "tls_config",
                {"insecure_skip_verify": True},
            ),
            "security-worker endpoint has no tls_config",
        ),
    ],
)
def test_observability_rejects_weak_scrape_auth_or_worker_exposure(
    mutate: Callable[..., None],
    message: str,
) -> None:
    rules, scrape, operations = _fixture()
    mutate(scrape)
    with pytest.raises(validator.ManifestError, match=message):
        validator.validate_observability(rules, scrape, operations)


@pytest.mark.parametrize(
    ("job_name", "target"),
    [
        ("security-api", "aida-api.example.com:80"),
        ("security-worker", "10.0.0.6:9101"),
        ("security-api", "10.0.0.5:80"),
        ("security-worker", "aida-worker-metrics.example.com:9101"),
    ],
)
def test_observability_rejects_non_cluster_scrape_targets(
    job_name: str,
    target: str,
) -> None:
    rules, scrape, operations = _fixture()
    job = _scrape_job(scrape, job_name)
    job["static_configs"][0]["targets"] = [target]
    with pytest.raises(validator.ManifestError, match="cluster-internal Service DNS"):
        validator.validate_observability(rules, scrape, operations)


def test_observability_rejects_inline_token_or_unknown_scrape_job() -> None:
    rules, scrape, operations = _fixture()
    scrape[0].value["scrape_configs"][0]["bearer_token"] = "literal-token"
    with pytest.raises(validator.ManifestError, match="inline secret field"):
        validator.validate_observability(rules, scrape, operations)

    rules, scrape, operations = _fixture()
    scrape[0].value["scrape_configs"][0]["labels"] = {"note": "password=hunter2"}
    with pytest.raises(validator.ManifestError, match="literal credential"):
        validator.validate_observability(rules, scrape, operations)

    rules, scrape, operations = _fixture()
    scrape[0].value["scrape_configs"].append(
        {
            "job_name": "public-worker",
            "metrics_path": "/metrics",
            "scheme": "http",
            "static_configs": [
                {"targets": ["aida-worker-metrics.ai-devsecops-staging.svc.cluster.local:9101"]}
            ],
        }
    )
    with pytest.raises(validator.ManifestError, match="unexpected scrape job"):
        validator.validate_observability(rules, scrape, operations)


def test_rule_tests_prove_firing_and_healthy_baseline_for_every_alert() -> None:
    rules_doc = yaml.safe_load(RULES_PATH.read_text(encoding="utf-8"))
    tests_doc = yaml.safe_load(TESTS_PATH.read_text(encoding="utf-8"))
    alert_rules = {rule["alert"]: rule for group in rules_doc["groups"] for rule in group["rules"]}
    assert set(alert_rules) == set(validator.OBSERVABILITY_ALERTS)
    assert tests_doc["rule_files"] == ["../rules/aida-alerts.yaml"]

    healthy_groups = [group for group in tests_doc["tests"] if "healthy baseline" in group["name"]]
    assert len(healthy_groups) == 1
    baseline_tests = healthy_groups[0]["alert_rule_test"]
    assert {item["alertname"] for item in baseline_tests} == set(alert_rules)
    assert all(item["exp_alerts"] == [] for item in baseline_tests)

    firing_tests: dict[str, list[dict[str, Any]]] = {alert: [] for alert in alert_rules}
    for group in tests_doc["tests"]:
        for item in group["alert_rule_test"]:
            if item["exp_alerts"]:
                firing_tests[item["alertname"]].append(item)
    for alert, rule in alert_rules.items():
        assert firing_tests[alert], f"no firing synthetic test for {alert}"
        for item in firing_tests[alert]:
            for expected_alert in item["exp_alerts"]:
                assert expected_alert["exp_annotations"] == rule["annotations"]
                for key, value in rule["labels"].items():
                    assert expected_alert["exp_labels"][key] == value


def test_operations_doc_covers_runbooks_and_special_operational_topics() -> None:
    operations = OPERATIONS_PATH.read_text(encoding="utf-8")
    for slug in {value[2] for value in validator.OBSERVABILITY_ALERTS.values()}:
        assert operations.count(f'<a id="runbook-{slug}"></a>') == 1
        section_start = operations.index(f'<a id="runbook-{slug}"></a>')
        next_anchor = operations.find('<a id="runbook-', section_start + 1)
        section = (
            operations[section_start:next_anchor]
            if next_anchor != -1
            else operations[section_start:]
        )
        for label in validator.OBSERVABILITY_RUNBOOK_LABELS:
            assert label in section
    for topic in (
        "### Metrics token rotation",
        "### Forwarding backlogs",
        "### Failed backups and restore expectations",
        "### Production rollback",
    ):
        assert topic in operations
    assert "credentials_file" in operations
    assert "SECURITY_SERVICE_METRICS_TOKEN" in operations
    readme = README_PATH.read_text(encoding="utf-8")
    for alert in validator.OBSERVABILITY_ALERTS:
        assert alert in readme
    assert "Prometheus Operator" in readme
    assert "not production\nSLOs" in readme
    assert "credentials_file" in readme
    assert "aida-worker-ingress" in readme


def test_worker_metrics_privacy_contract_accepts_shipped_manifests() -> None:
    documents = _worker_documents()
    validator.validate_worker_metrics_privacy(documents, "dev")

    service = next(d for d in documents if d.value["kind"] == "Service")
    service.value["spec"]["type"] = "NodePort"
    with pytest.raises(validator.ManifestError, match="must stay a ClusterIP"):
        validator.validate_worker_metrics_privacy(documents, "dev")


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (
            lambda documents: (
                next(d for d in documents if d.value["kind"] == "NetworkPolicy")
                .value["spec"]["ingress"][0]
                .update({"from": [{}]})
            ),
            "only from namespace monitoring",
        ),
        (
            lambda documents: (
                next(d for d in documents if d.value["kind"] == "NetworkPolicy")
                .value["spec"]["ingress"][0]
                .update(
                    {"ports": [{"protocol": "TCP", "port": 9101}, {"protocol": "TCP", "port": 80}]}
                )
            ),
            "only on TCP 9101",
        ),
        (
            lambda documents: (
                next(d for d in documents if d.value["kind"] == "Service")
                .value["spec"]
                .update({"externalIPs": ["192.0.2.10"]})
            ),
            "must stay a ClusterIP",
        ),
        (
            lambda documents: documents.append(
                validator.Document(
                    "ingress.yaml",
                    {
                        "apiVersion": "networking.k8s.io/v1",
                        "kind": "Ingress",
                        "metadata": {"name": "bad-worker-metrics"},
                        "spec": {
                            "rules": [
                                {
                                    "host": "metrics.example.com",
                                    "http": {
                                        "paths": [
                                            {
                                                "path": "/",
                                                "backend": {
                                                    "service": {
                                                        "name": "aida-worker-metrics",
                                                        "port": {"number": 9101},
                                                    }
                                                },
                                            }
                                        ]
                                    },
                                }
                            ]
                        },
                    },
                )
            ),
            "must not expose aida-worker-metrics",
        ),
    ],
)
def test_worker_metrics_privacy_rejects_exposure(
    mutate: Callable[[list[validator.Document]], object],
    message: str,
) -> None:
    documents = deepcopy(_worker_documents())
    mutate(documents)
    with pytest.raises(validator.ManifestError, match=message):
        validator.validate_worker_metrics_privacy(documents, "dev")
