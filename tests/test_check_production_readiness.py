"""Tests for the fail-closed production readiness preflight."""

from __future__ import annotations

import io
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
import yaml

from scripts import check_production_readiness as readiness
from scripts import validate_manifests as validator

REPO = Path(__file__).resolve().parents[1]
BASE_DIR = REPO / "deploy" / "kubernetes" / "base"
PRODUCTION_DIR = REPO / "deploy" / "kubernetes" / "overlays" / "production"
EXTERNAL_SECRETS_DIR = REPO / "deploy" / "kubernetes" / "components" / "external-secrets"
FORWARDER_DIR = REPO / "deploy" / "kubernetes" / "components" / "policy-report-forwarder"
POSTGRES_DIR = REPO / "deploy" / "kubernetes" / "components" / "postgres"
OBJECT_STORE_DIR = REPO / "deploy" / "kubernetes" / "components" / "object-store"
NOW = datetime(2026, 12, 20, 12, 0, tzinfo=UTC)
REPLACED_HOST = "aida.prod.acme-corp.net"


def _load(path: Path) -> list[validator.Document]:
    return validator.load_documents(path.read_text(encoding="utf-8"), str(path))


def _find(
    documents: list[validator.Document],
    kind: str,
    name: str | None = None,
) -> dict[str, Any]:
    matches = [
        document.value
        for document in documents
        if document.value.get("kind") == kind
        and (name is None or document.value.get("metadata", {}).get("name") == name)
    ]
    assert len(matches) == 1, f"expected one {kind} {name}, got {len(matches)}"
    return matches[0]


def _repository_production_documents() -> list[validator.Document]:
    documents: list[validator.Document] = []
    documents.extend(_load(PRODUCTION_DIR / "ingress.yaml"))
    documents.extend(_load(BASE_DIR / "networkpolicy-default-deny.yaml"))
    app_egress = _load(BASE_DIR / "networkpolicy-app-egress.yaml")
    patch = yaml.safe_load((PRODUCTION_DIR / "app-egress-patch.yaml").read_text(encoding="utf-8"))
    assert isinstance(patch, list)
    for operation in patch:
        assert operation["op"] == "add"
        assert operation["path"] == "/spec/egress/-"
        app_egress[0].value["spec"]["egress"].append(operation["value"])
    documents.extend(app_egress)
    documents.extend(_load(FORWARDER_DIR / "networkpolicy.yaml"))
    documents.extend(_load(EXTERNAL_SECRETS_DIR / "external-secret.yaml"))
    documents.extend(_load(EXTERNAL_SECRETS_DIR / "policy-report-forwarder-external-secret.yaml"))
    return documents


def _replaced_documents() -> list[validator.Document]:
    documents = _repository_production_documents()
    ingress = _find(documents, "Ingress")
    ingress["spec"]["tls"][0]["hosts"] = [REPLACED_HOST]
    ingress["spec"]["rules"][0]["host"] = REPLACED_HOST
    policy = _find(documents, "NetworkPolicy", readiness.APP_EGRESS_POLICY)
    for rule in policy["spec"]["egress"]:
        ports = {entry.get("port") for entry in rule.get("ports", []) if isinstance(entry, dict)}
        for peer in rule.get("to", []):
            block = peer.get("ipBlock") if isinstance(peer, dict) else None
            if isinstance(block, dict) and block.get("cidr") == "10.0.0.0/8":
                block["cidr"] = "10.42.10.0/24" if 5432 in ports else "10.42.20.0/24"
    return documents


def _external_secret(documents: list[validator.Document], name: str) -> dict[str, Any]:
    return _find(documents, "ExternalSecret", name)


def _app_egress(documents: list[validator.Document]) -> dict[str, Any]:
    return _find(documents, "NetworkPolicy", readiness.APP_EGRESS_POLICY)


def _forwarder_egress(documents: list[validator.Document]) -> dict[str, Any]:
    return _find(documents, "NetworkPolicy", readiness.FORWARDER_EGRESS_POLICY)


def _private_rules(documents: list[validator.Document]) -> list[dict[str, Any]]:
    rules: list[dict[str, Any]] = []
    for rule in _app_egress(documents)["spec"]["egress"]:
        if not isinstance(rule, dict):
            continue
        for peer in rule.get("to", []):
            block = peer.get("ipBlock") if isinstance(peer, dict) else None
            if isinstance(block, dict) and block.get("cidr") != "0.0.0.0/0":
                rules.append(rule)
                break
    return rules


def _summary(documents: list[validator.Document]) -> dict[str, Any]:
    return readiness.evaluate_production_readiness(documents, now=NOW)


def _failure_text(summary: dict[str, Any]) -> str:
    return "\n".join(failure["message"] for failure in summary["failures"])


def test_repository_placeholder_production_values_are_rejected() -> None:
    summary = _summary(_repository_production_documents())

    assert summary["ok"] is False
    assert summary["decision"] == "fail"
    assert summary["evaluated_at"] == "2026-12-20T12:00:00Z"
    assert summary["checks"]["ingress"]["ok"] is False
    assert summary["checks"]["network_egress"]["ok"] is False
    assert summary["checks"]["external_secrets"]["ok"] is True
    assert summary["checks"]["in_cluster_data"]["ok"] is True
    text = _failure_text(summary)
    assert "aida.example.com" in text
    assert "10.0.0.0/8" in text


def test_fully_replaced_production_configuration_is_accepted() -> None:
    summary = _summary(_replaced_documents())

    assert summary["ok"] is True
    assert summary["decision"] == "pass"
    assert summary["failure_count"] == 0
    assert summary["failures"] == []
    assert all(check["ok"] for check in summary["checks"].values())
    assert summary["documents"] == len(_replaced_documents())


@pytest.mark.parametrize(
    "host",
    [
        "aida.example.com",
        "aida-staging.example.com",
        "api.example.net",
        "aida.placeholder.net",
        "aida.todo.net",
        "aida.example.org",
    ],
)
def test_placeholder_ingress_hosts_are_rejected(host: str) -> None:
    documents = _replaced_documents()
    ingress = _find(documents, "Ingress")
    ingress["spec"]["tls"][0]["hosts"] = [host]
    ingress["spec"]["rules"][0]["host"] = host

    summary = _summary(documents)

    assert summary["ok"] is False
    assert summary["checks"]["ingress"]["ok"] is False
    assert host in _failure_text(summary)


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (lambda ingress: ingress["spec"].pop("tls"), "must define a TLS block"),
        (
            lambda ingress: ingress["spec"]["tls"][0].update({"secretName": ""}),
            "no configured TLS secretName",
        ),
        (
            lambda ingress: ingress["spec"]["tls"][0].update({"secretName": "REPLACE_ME"}),
            "placeholder TLS secretName",
        ),
        (
            lambda ingress: ingress["spec"]["tls"][0].update({"secretName": "bad/secret"}),
            "invalid or placeholder TLS secretName",
        ),
        (
            lambda ingress: ingress["spec"]["tls"][0].update({"hosts": []}),
            "must list at least one TLS host",
        ),
        (
            lambda ingress: ingress["spec"]["tls"][0].update({"hosts": ["other.example.net"]}),
            "not covered by a configured TLS block",
        ),
    ],
)
def test_missing_or_placeholder_tls_configuration_is_rejected(
    mutate: Any,
    message: str,
) -> None:
    documents = _replaced_documents()
    mutate(_find(documents, "Ingress"))

    summary = _summary(documents)

    assert summary["ok"] is False
    assert summary["checks"]["ingress"]["ok"] is False
    assert message in _failure_text(summary)


def test_duplicate_or_missing_ingress_is_rejected() -> None:
    documents = _replaced_documents()
    ingress = _find(documents, "Ingress")
    documents.append(validator.Document("test", json.loads(json.dumps(ingress))))
    summary = _summary(documents)
    assert summary["ok"] is False
    assert "expected exactly one production Ingress" in _failure_text(summary)

    documents = [document for document in documents if document.value.get("kind") != "Ingress"]
    summary = _summary(documents)
    assert summary["ok"] is False
    assert "no production Ingress" in _failure_text(summary)


@pytest.mark.parametrize(
    "cidr",
    [
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "10.0.0.0/12",
        "10.42.0.0/16",
        "10.42.0.0/20",
    ],
)
def test_broad_private_egress_cidrs_are_rejected(cidr: str) -> None:
    documents = _replaced_documents()
    rules = _private_rules(documents)
    assert len(rules) == 2
    for rule in rules:
        rule["to"][0]["ipBlock"]["cidr"] = cidr

    summary = _summary(documents)

    assert summary["ok"] is False
    assert summary["checks"]["network_egress"]["ok"] is False
    text = _failure_text(summary)
    assert cidr in text
    assert "broader than the narrowed /24 bound" in text


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (
            lambda documents: _private_rules(documents)[0]["ports"][0].update({"port": 3306}),
            "may allow only TCP 5432 and 443",
        ),
        (
            lambda documents: _private_rules(documents)[1]["to"][0]["ipBlock"].update(
                {"cidr": "169.254.1.0/24"}
            ),
            "metadata/link-local",
        ),
        (
            lambda documents: _forwarder_egress(documents)["spec"]["egress"][2]["to"][0][
                "ipBlock"
            ].update({"cidr": "10.96.0.0/24"}),
            "single-host /32 route",
        ),
        (
            lambda documents: _app_egress(documents)["spec"]["egress"][0]["to"][0].update(
                {"namespaceSelector": {}}
            ),
            "namespaceSelector is broad",
        ),
        (
            lambda documents: _app_egress(documents)["spec"]["egress"][0]["to"][0].update(
                {"podSelector": {}}
            ),
            "podSelector is broad",
        ),
    ],
)
def test_overbroad_or_unbounded_network_rules_are_rejected(
    mutate: Any,
    message: str,
) -> None:
    documents = _replaced_documents()
    mutate(documents)

    summary = _summary(documents)

    assert summary["ok"] is False
    assert summary["checks"]["network_egress"]["ok"] is False
    assert message in _failure_text(summary)


def test_missing_private_endpoint_egress_rules_are_rejected() -> None:
    documents = _replaced_documents()
    policy = _app_egress(documents)
    policy["spec"]["egress"] = [
        rule
        for rule in policy["spec"]["egress"]
        if not any(
            isinstance(peer, dict)
            and isinstance(peer.get("ipBlock"), dict)
            and peer["ipBlock"].get("cidr") != "0.0.0.0/0"
            for peer in rule.get("to", [])
        )
    ]

    summary = _summary(documents)

    assert summary["ok"] is False
    text = _failure_text(summary)
    assert "must include a narrowed private endpoint egress rule for TCP 5432" in text
    assert "must include a narrowed private endpoint egress rule for TCP 443" in text


def test_public_egress_must_keep_private_and_metadata_exclusions() -> None:
    documents = _replaced_documents()
    public_rule = next(
        rule
        for rule in _app_egress(documents)["spec"]["egress"]
        if any(
            isinstance(peer, dict)
            and isinstance(peer.get("ipBlock"), dict)
            and peer["ipBlock"].get("cidr") == "0.0.0.0/0"
            for peer in rule.get("to", [])
        )
    )
    block = public_rule["to"][0]["ipBlock"]
    block["except"] = [cidr for cidr in block["except"] if cidr != "10.0.0.0/8"]

    summary = _summary(documents)

    assert summary["ok"] is False
    assert "public egress must exclude 10.0.0.0/8" in _failure_text(summary)


def test_public_egress_rejects_database_port() -> None:
    documents = _replaced_documents()
    public_rule = next(
        rule
        for rule in _app_egress(documents)["spec"]["egress"]
        if any(
            isinstance(peer, dict)
            and isinstance(peer.get("ipBlock"), dict)
            and peer["ipBlock"].get("cidr") == "0.0.0.0/0"
            for peer in rule.get("to", [])
        )
    )
    public_rule["ports"].append({"protocol": "TCP", "port": 5432})

    summary = _summary(documents)

    assert summary["ok"] is False
    assert "public egress may allow only TCP 22 and 443" in _failure_text(summary)


def test_narrowed_public_egress_cidr_is_accepted() -> None:
    documents = _replaced_documents()
    public_rule = next(
        rule
        for rule in _app_egress(documents)["spec"]["egress"]
        if any(
            isinstance(peer, dict)
            and isinstance(peer.get("ipBlock"), dict)
            and peer["ipBlock"].get("cidr") == "0.0.0.0/0"
            for peer in rule.get("to", [])
        )
    )
    for peer in public_rule["to"]:
        peer["ipBlock"] = {"cidr": "203.0.113.0/24"}

    summary = _summary(documents)

    assert summary["ok"] is True
    assert summary["decision"] == "pass"


def test_invalid_or_ipv6_egress_cidrs_are_rejected() -> None:
    documents = _replaced_documents()
    _private_rules(documents)[0]["to"][0]["ipBlock"]["cidr"] = "not-a-cidr"
    summary = _summary(documents)
    assert summary["ok"] is False
    assert "invalid CIDR" in _failure_text(summary)

    documents = _replaced_documents()
    _private_rules(documents)[0]["to"][0]["ipBlock"]["cidr"] = "2001:db8::/64"
    summary = _summary(documents)
    assert summary["ok"] is False
    assert "must be IPv4" in _failure_text(summary)


def test_invalid_ipblock_exception_is_rejected() -> None:
    documents = _replaced_documents()
    public_rule = next(
        rule
        for rule in _app_egress(documents)["spec"]["egress"]
        if any(
            isinstance(peer, dict)
            and isinstance(peer.get("ipBlock"), dict)
            and peer["ipBlock"].get("cidr") == "0.0.0.0/0"
            for peer in rule.get("to", [])
        )
    )
    public_rule["to"][0]["ipBlock"]["except"][0] = "2001:db8::/32"

    summary = _summary(documents)

    assert summary["ok"] is False
    assert "is not IPv4" in _failure_text(summary)


def test_port_ranges_and_missing_ports_are_rejected() -> None:
    documents = _replaced_documents()
    _private_rules(documents)[0]["ports"][0]["endPort"] = 5500
    summary = _summary(documents)
    assert summary["ok"] is False
    assert "must not use port ranges" in _failure_text(summary)

    documents = _replaced_documents()
    _private_rules(documents)[0].pop("ports")
    summary = _summary(documents)
    assert summary["ok"] is False
    assert "must declare explicit ports" in _failure_text(summary)


def test_required_network_policies_are_enforced() -> None:
    documents = [
        document
        for document in _replaced_documents()
        if not (
            document.value.get("kind") == "NetworkPolicy"
            and document.value.get("metadata", {}).get("name") == readiness.FORWARDER_EGRESS_POLICY
        )
    ]

    summary = _summary(documents)

    assert summary["ok"] is False
    assert "missing required production NetworkPolicy" in _failure_text(summary)
    assert readiness.FORWARDER_EGRESS_POLICY in _failure_text(summary)


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (
            lambda documents: _external_secret(documents, "aida-service-secrets")["spec"].update(
                {"secretStoreRef": {"kind": "SecretStore", "name": "local"}}
            ),
            "must reference ClusterSecretStore/aida-secrets",
        ),
        (
            lambda documents: _external_secret(documents, "aida-policy-report-forwarder")[
                "spec"
            ].update({"secretStoreRef": {"kind": "ClusterSecretStore", "name": "other-store"}}),
            "must reference ClusterSecretStore/aida-secrets",
        ),
        (
            lambda documents: _external_secret(documents, "aida-service-secrets")["spec"][
                "data"
            ].pop(),
            "must map SECURITY_SERVICE_METRICS_TOKEN",
        ),
        (
            lambda documents: _external_secret(documents, "aida-service-secrets")["spec"]["data"][
                0
            ]["remoteRef"].update({"key": "REPLACE_ME"}),
            "is a placeholder",
        ),
        (
            lambda documents: _external_secret(documents, "aida-policy-report-forwarder")["spec"][
                "data"
            ][1]["remoteRef"].update(
                {
                    "key": _external_secret(documents, "aida-policy-report-forwarder")["spec"][
                        "data"
                    ][0]["remoteRef"]["key"]
                }
            ),
            "must use distinct remote keys",
        ),
        (
            lambda documents: _external_secret(documents, "aida-service-secrets")["spec"]["data"][
                1
            ]["remoteRef"].update(
                {
                    "key": _external_secret(documents, "aida-service-secrets")["spec"]["data"][0][
                        "remoteRef"
                    ]["key"]
                }
            ),
            "must use distinct remote keys",
        ),
        (
            lambda documents: _external_secret(documents, "aida-service-secrets")["spec"].update(
                {"target": {"name": "other-secret"}}
            ),
            "must own Secret",
        ),
        (
            lambda documents: _external_secret(documents, "aida-service-secrets")["spec"].update(
                {"dataFrom": [{"extract": {"key": "other/secret"}}]}
            ),
            "must not use dataFrom",
        ),
    ],
)
def test_invalid_external_secret_references_are_rejected(
    mutate: Any,
    message: str,
) -> None:
    documents = _replaced_documents()
    mutate(documents)

    summary = _summary(documents)

    assert summary["ok"] is False
    assert summary["checks"]["external_secrets"]["ok"] is False
    assert message in _failure_text(summary)


def test_external_secret_name_set_and_plaintext_secrets_are_enforced() -> None:
    documents = _replaced_documents()
    documents = [
        document
        for document in documents
        if not (
            document.value.get("kind") == "ExternalSecret"
            and document.value.get("metadata", {}).get("name") == "aida-policy-report-forwarder"
        )
    ]
    summary = _summary(documents)
    assert summary["ok"] is False
    assert "missing production ExternalSecret(s): aida-policy-report-forwarder" in _failure_text(
        summary
    )

    documents = _replaced_documents()
    documents.append(
        validator.Document(
            "test",
            {
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": {"name": "aida-service-secrets"},
                "stringData": {"AIDA_API_TOKEN": "plaintext"},
            },
        )
    )
    summary = _summary(documents)
    assert summary["ok"] is False
    assert "plaintext Secret manifests are not allowed" in _failure_text(summary)


@pytest.mark.parametrize(
    "path",
    [
        POSTGRES_DIR / "postgres-statefulset.yaml",
        POSTGRES_DIR / "postgres-service.yaml",
        POSTGRES_DIR / "postgres-backup-cronjob.yaml",
        POSTGRES_DIR / "postgres-backup-pvc.yaml",
        POSTGRES_DIR / "postgres-networkpolicy.yaml",
        OBJECT_STORE_DIR / "statefulset.yaml",
        OBJECT_STORE_DIR / "service.yaml",
        OBJECT_STORE_DIR / "bucket-job.yaml",
    ],
)
def test_in_cluster_data_and_backup_resources_are_rejected(path: Path) -> None:
    documents = _replaced_documents()
    documents.extend(_load(path))

    summary = _summary(documents)

    assert summary["ok"] is False
    assert summary["checks"]["in_cluster_data"]["ok"] is False
    assert "in_cluster_data" in {failure["check"] for failure in summary["failures"]}


@pytest.mark.parametrize(
    "component",
    ["offsite-backup", "restore-drill", "artifact-retention"],
)
def test_opt_in_components_are_rejected_in_production(component: str) -> None:
    component_dir = REPO / "deploy" / "kubernetes" / "components" / component
    kustomization = yaml.safe_load(
        (component_dir / "kustomization.yaml").read_text(encoding="utf-8")
    )
    assert kustomization["kind"] == "Component"
    for resource in kustomization["resources"]:
        for document in _load(component_dir / resource):
            documents = _replaced_documents()
            documents.append(document)
            summary = _summary(documents)
            assert summary["ok"] is False
            check = summary["checks"]["in_cluster_data"]
            assert check["ok"] is False
            assert f"{document.value.get('kind')}/" in _failure_text(summary)


def test_in_cluster_database_image_is_rejected_even_when_renamed() -> None:
    documents = _replaced_documents()
    postgres = _load(POSTGRES_DIR / "postgres-statefulset.yaml")[0]
    postgres.value["metadata"]["name"] = "custom-db"
    postgres.value["metadata"]["labels"] = {"app.kubernetes.io/component": "worker"}
    postgres.value["spec"]["template"]["metadata"]["labels"] = {}
    documents.append(postgres)

    summary = _summary(documents)

    assert summary["ok"] is False
    assert "workload image is an in-cluster data/backup image" in _failure_text(summary)


def _yaml_text(documents: list[validator.Document]) -> str:
    return yaml.safe_dump_all(
        [document.value for document in documents],
        sort_keys=False,
    )


def test_cli_accepts_replaced_manifests_and_rejects_placeholders(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    replaced_path = tmp_path / "production-replaced.yaml"
    replaced_path.write_text(_yaml_text(_replaced_documents()), encoding="utf-8")
    assert readiness.main([str(replaced_path)]) == 0
    captured = capsys.readouterr()
    summary = json.loads(captured.out)
    assert summary["ok"] is True
    assert summary["decision"] == "pass"
    assert summary["source"] == str(replaced_path)
    assert captured.err == ""

    placeholder_path = tmp_path / "production-placeholder.yaml"
    placeholder_path.write_text(_yaml_text(_repository_production_documents()), encoding="utf-8")
    assert readiness.main([str(placeholder_path)]) == 1
    captured = capsys.readouterr()
    summary = json.loads(captured.out)
    assert summary["ok"] is False
    assert summary["decision"] == "fail"
    assert "production preflight failed [ingress]" in captured.err
    assert "production preflight failed [network_egress]" in captured.err


def test_cli_reads_stdin_and_fails_closed_on_bad_input(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(
        "sys.stdin",
        io.StringIO(_yaml_text(_replaced_documents())),
    )
    assert readiness.main(["-"]) == 0
    captured = capsys.readouterr()
    assert json.loads(captured.out)["ok"] is True
    assert captured.err == ""

    bad_yaml = tmp_path / "bad.yaml"
    bad_yaml.write_text("kind: [unterminated\n", encoding="utf-8")
    assert readiness.main([str(bad_yaml)]) == 1
    captured = capsys.readouterr()
    summary = json.loads(captured.out)
    assert summary["ok"] is False
    assert summary["failures"][0]["check"] == "input"
    assert "cannot read production manifests" in captured.err

    assert readiness.main([str(tmp_path / "missing.yaml")]) == 1
    captured = capsys.readouterr()
    summary = json.loads(captured.out)
    assert summary["failures"][0]["check"] == "input"

    monkeypatch.setattr("sys.stdin", io.StringIO(_yaml_text(_replaced_documents())))
    assert readiness.main(["-", "-"]) == 1
    captured = capsys.readouterr()
    assert "stdin may be read only once" in captured.err


def test_cli_does_not_echo_manifest_content_on_parse_error(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    malformed = tmp_path / "malformed-secret.yaml"
    malformed.write_text(
        'apiVersion: v1\nkind: Secret\nstringData:\n  TOKEN: "sensitive-value\n  broken: [\n',
        encoding="utf-8",
    )

    assert readiness.main([str(malformed)]) == 1
    captured = capsys.readouterr()
    assert "sensitive-value" not in captured.out
    assert "sensitive-value" not in captured.err
    summary = json.loads(captured.out)
    assert summary["failures"][0]["check"] == "input"
    assert "invalid YAML/JSON" in summary["failures"][0]["message"]


def test_cli_renders_the_default_overlay_with_kustomize(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    calls: list[tuple[str, Path]] = []
    rendered = _yaml_text(_replaced_documents())

    def fake_run_kustomize(kustomize: str, path: Path) -> str:
        calls.append((kustomize, path))
        return rendered

    monkeypatch.setattr(readiness, "run_kustomize", fake_run_kustomize)
    assert readiness.main(["--kustomize", "kustomize-test"]) == 0
    captured = capsys.readouterr()
    summary = json.loads(captured.out)
    assert summary["ok"] is True
    assert summary["source"] == str(readiness.DEFAULT_OVERLAY)
    assert calls == [("kustomize-test", readiness.DEFAULT_OVERLAY)]

    def failing_run_kustomize(kustomize: str, path: Path) -> str:
        raise readiness.ManifestError("kustomize build failed")

    monkeypatch.setattr(readiness, "run_kustomize", failing_run_kustomize)
    assert readiness.main([]) == 1
    captured = capsys.readouterr()
    summary = json.loads(captured.out)
    assert summary["failures"][0]["check"] == "input"
    assert "kustomize build failed" in captured.err


def test_summary_failure_details_are_bounded() -> None:
    documents = _replaced_documents()
    ingress = _find(documents, "Ingress")
    ingress["spec"]["tls"][0]["hosts"] = ["aida.example.com"]
    ingress["spec"]["rules"][0]["host"] = "aida.example.com"
    for _ in range(readiness.MAX_FAILURE_DETAILS + 3):
        documents.append(validator.Document("test", json.loads(json.dumps(ingress))))

    summary = _summary(documents)

    assert summary["ok"] is False
    assert summary["failure_count"] > readiness.MAX_FAILURE_DETAILS
    assert len(summary["failures"]) == readiness.MAX_FAILURE_DETAILS
