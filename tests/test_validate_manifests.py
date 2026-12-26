"""Structural manifest validator tests for the Phase 6 PolicyReport forwarder."""

from __future__ import annotations

from collections.abc import Callable
from copy import deepcopy
from pathlib import Path
from typing import Any

import pytest
import yaml

from scripts import validate_manifests as validator

REPO = Path(__file__).resolve().parents[1]
FORWARDER_DIR = REPO / "deploy" / "kubernetes" / "components" / "policy-report-forwarder"
EXTERNAL_SECRETS_DIR = REPO / "deploy" / "kubernetes" / "components" / "external-secrets"
BASE_DIR = REPO / "deploy" / "kubernetes" / "base"
DIGEST_IMAGE = "ghcr.io/jesser0103/ai-devsecops@sha256:" + "a" * 64
Mutator = Callable[[list[validator.Document]], None]


def _load_documents(path: Path) -> list[validator.Document]:
    documents: list[validator.Document] = []
    for value in yaml.safe_load_all(path.read_text(encoding="utf-8")):
        if isinstance(value, dict) and value:
            documents.append(validator.Document(str(path), deepcopy(value)))
    return documents


def _forwarder_documents(*, include_base_policies: bool = False) -> list[validator.Document]:
    documents: list[validator.Document] = []
    for filename in ("serviceaccount.yaml", "rbac.yaml", "networkpolicy.yaml", "cronjob.yaml"):
        documents.extend(_load_documents(FORWARDER_DIR / filename))
    documents.extend(_load_documents(BASE_DIR / "networkpolicy-api-ingress.yaml"))
    if include_base_policies:
        documents.extend(_load_documents(BASE_DIR / "networkpolicy-app-egress.yaml"))
        documents.extend(_load_documents(BASE_DIR / "networkpolicy-default-deny.yaml"))
    _container(documents)["image"] = DIGEST_IMAGE
    return documents


def _document(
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


def _cronjob(documents: list[validator.Document]) -> dict[str, Any]:
    return _document(documents, "CronJob", validator.FORWARDER_NAME)


def _role(documents: list[validator.Document]) -> dict[str, Any]:
    return _document(documents, "Role", validator.FORWARDER_NAME)


def _role_binding(documents: list[validator.Document]) -> dict[str, Any]:
    return _document(documents, "RoleBinding", validator.FORWARDER_NAME)


def _pod_spec(documents: list[validator.Document]) -> dict[str, Any]:
    return _cronjob(documents)["spec"]["jobTemplate"]["spec"]["template"]["spec"]


def _pod_labels(documents: list[validator.Document]) -> dict[str, Any]:
    return _cronjob(documents)["spec"]["jobTemplate"]["spec"]["template"]["metadata"]["labels"]


def _container(documents: list[validator.Document]) -> dict[str, Any]:
    return _pod_spec(documents)["containers"][0]


def _network_policy(documents: list[validator.Document]) -> dict[str, Any]:
    return _document(documents, "NetworkPolicy", validator.FORWARDER_NETWORK_POLICY)


def _api_ingress_policy(documents: list[validator.Document]) -> dict[str, Any]:
    return _document(documents, "NetworkPolicy", validator.API_INGRESS_NETWORK_POLICY)


def _api_forwarder_rule(documents: list[validator.Document]) -> dict[str, Any]:
    expected_peer = {
        "podSelector": {"matchLabels": {"app.kubernetes.io/name": validator.FORWARDER_NAME}}
    }
    for rule in _api_ingress_policy(documents)["spec"]["ingress"]:
        if rule.get("from") == [expected_peer]:
            return rule
    raise AssertionError("API ingress forwarder rule was not found")


def _remove_api_forwarder_rule(documents: list[validator.Document]) -> None:
    rule = _api_forwarder_rule(documents)
    policy = _api_ingress_policy(documents)
    policy["spec"]["ingress"][:] = [
        candidate for candidate in policy["spec"]["ingress"] if candidate is not rule
    ]


def _set_api_forwarder_ports(ports: list[dict[str, Any]]) -> Mutator:
    def mutate(documents: list[validator.Document]) -> None:
        _api_forwarder_rule(documents)["ports"] = ports

    return mutate


def _add_api_forwarder_port(documents: list[validator.Document]) -> None:
    _api_forwarder_rule(documents)["ports"].append({"protocol": "TCP", "port": 80})


def _change_api_forwarder_peer_name(documents: list[validator.Document]) -> None:
    peer = _api_forwarder_rule(documents)["from"][0]
    peer["podSelector"]["matchLabels"]["app.kubernetes.io/name"] = "other"


def _add_api_forwarder_namespace_selector(documents: list[validator.Document]) -> None:
    _api_forwarder_rule(documents)["from"][0]["namespaceSelector"] = {}


def _set_cron_spec(field: str, value: Any) -> Mutator:
    def mutate(documents: list[validator.Document]) -> None:
        _cronjob(documents)["spec"][field] = value

    return mutate


def _set_job_spec(field: str, value: Any) -> Mutator:
    def mutate(documents: list[validator.Document]) -> None:
        _cronjob(documents)["spec"]["jobTemplate"]["spec"][field] = value

    return mutate


def _set_pod_spec(field: str, value: Any) -> Mutator:
    def mutate(documents: list[validator.Document]) -> None:
        _pod_spec(documents)[field] = value

    return mutate


def _set_container(field: str, value: Any) -> Mutator:
    def mutate(documents: list[validator.Document]) -> None:
        _container(documents)[field] = value

    return mutate


def _set_pod_label(field: str, value: Any) -> Mutator:
    def mutate(documents: list[validator.Document]) -> None:
        _pod_labels(documents)[field] = value

    return mutate


def _set_role_rule(field: str, value: Any) -> Mutator:
    def mutate(documents: list[validator.Document]) -> None:
        _role(documents)["rules"][0][field] = value

    return mutate


def _append_rule(documents: list[validator.Document]) -> None:
    _role(documents)["rules"].append(
        {"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"]}
    )


def _binding_wrong_subject(documents: list[validator.Document]) -> None:
    _role_binding(documents)["subjects"][0]["name"] = "other"


def _binding_cluster_role(documents: list[validator.Document]) -> None:
    _role_binding(documents)["roleRef"]["kind"] = "ClusterRole"


def _add_cluster_role_binding(documents: list[validator.Document]) -> None:
    documents.append(
        validator.Document(
            "test",
            {
                "apiVersion": "rbac.authorization.k8s.io/v1",
                "kind": "ClusterRoleBinding",
                "metadata": {"name": "aida-forwarder-cluster-binding"},
                "roleRef": {
                    "apiGroup": "rbac.authorization.k8s.io",
                    "kind": "ClusterRole",
                    "name": "cluster-admin",
                },
                "subjects": [{"kind": "ServiceAccount", "name": validator.FORWARDER_NAME}],
            },
        )
    )


def _add_extra_role_binding(documents: list[validator.Document]) -> None:
    documents.append(
        validator.Document(
            "test",
            {
                "apiVersion": "rbac.authorization.k8s.io/v1",
                "kind": "RoleBinding",
                "metadata": {"name": "aida-extra-forwarder-binding"},
                "roleRef": {
                    "apiGroup": "rbac.authorization.k8s.io",
                    "kind": "Role",
                    "name": "aida-extra-role",
                },
                "subjects": [{"kind": "ServiceAccount", "name": validator.FORWARDER_NAME}],
            },
        )
    )


def _projected_sources(documents: list[validator.Document]) -> list[dict[str, Any]]:
    volumes = _pod_spec(documents)["volumes"]
    volume = next(volume for volume in volumes if "projected" in volume)
    return volume["projected"]["sources"]


def _remove_source(key: str) -> Mutator:
    def mutate(documents: list[validator.Document]) -> None:
        sources = _projected_sources(documents)
        sources[:] = [source for source in sources if key not in source]

    return mutate


def _add_secret_source(documents: list[validator.Document]) -> None:
    _projected_sources(documents).append({"secret": {"name": "aida-policy-report-forwarder"}})


def _set_token_expiration(seconds: Any) -> Mutator:
    def mutate(documents: list[validator.Document]) -> None:
        sources = _projected_sources(documents)
        token = next(
            source["serviceAccountToken"] for source in sources if "serviceAccountToken" in source
        )
        token["expirationSeconds"] = seconds

    return mutate


def _set_sa_mount_read_only(value: Any) -> Mutator:
    def mutate(documents: list[validator.Document]) -> None:
        mounts = _container(documents)["volumeMounts"]
        mount = next(
            mount
            for mount in mounts
            if mount.get("mountPath") == "/var/run/secrets/kubernetes.io/serviceaccount"
        )
        mount["readOnly"] = value

    return mutate


def _add_secret_volume(documents: list[validator.Document]) -> None:
    _pod_spec(documents)["volumes"].append(
        {"name": "extra", "secret": {"secretName": "aida-policy-report-forwarder"}}
    )


def _unbounded_empty_dir(documents: list[validator.Document]) -> None:
    volumes = _pod_spec(documents)["volumes"]
    tmp = next(volume for volume in volumes if "emptyDir" in volume)
    tmp["emptyDir"] = {}


def _kube_api_peer(documents: list[validator.Document]) -> dict[str, Any]:
    policy = _network_policy(documents)
    for rule in policy["spec"]["egress"]:
        for peer in rule.get("to", []):
            if "ipBlock" in peer:
                return peer
    raise AssertionError("Kubernetes API egress peer was not found")


def _set_kube_api_cidr(cidr: str) -> Mutator:
    def mutate(documents: list[validator.Document]) -> None:
        _kube_api_peer(documents)["ipBlock"]["cidr"] = cidr

    return mutate


def _add_kube_api_exception(documents: list[validator.Document]) -> None:
    _kube_api_peer(documents)["ipBlock"]["except"] = ["10.96.0.2/32"]


def _egress_rule(documents: list[validator.Document], selector_key: str) -> dict[str, Any]:
    policy = _network_policy(documents)
    for rule in policy["spec"]["egress"]:
        for peer in rule.get("to", []):
            selector = peer.get(selector_key)
            if isinstance(selector, dict):
                return rule
    raise AssertionError(f"egress rule with {selector_key} was not found")


def _add_api_service_port(documents: list[validator.Document]) -> None:
    for rule in _network_policy(documents)["spec"]["egress"]:
        for peer in rule.get("to", []):
            selector = peer.get("podSelector")
            if (
                isinstance(selector, dict)
                and selector.get("matchLabels", {}).get("app.kubernetes.io/name") == "aida-api"
            ):
                rule["ports"].append({"protocol": "TCP", "port": 80})
                return
    raise AssertionError("API service egress rule was not found")


def _set_dns_port(port: int) -> Mutator:
    def mutate(documents: list[validator.Document]) -> None:
        rule = _egress_rule(documents, "namespaceSelector")
        for entry in rule["ports"]:
            entry["port"] = port

    return mutate


def _remove_rule(selector_key: str) -> Mutator:
    def mutate(documents: list[validator.Document]) -> None:
        policy = _network_policy(documents)
        policy["spec"]["egress"][:] = [
            rule
            for rule in policy["spec"]["egress"]
            if not any(selector_key in peer for peer in rule.get("to", []))
        ]

    return mutate


def _set_policy_types(values: list[str]) -> Mutator:
    def mutate(documents: list[validator.Document]) -> None:
        _network_policy(documents)["spec"]["policyTypes"] = values

    return mutate


def _change_network_policy_selector(documents: list[validator.Document]) -> None:
    _network_policy(documents)["spec"]["podSelector"]["matchLabels"]["app.kubernetes.io/name"] = (
        "other"
    )


def _add_matching_network_policy(documents: list[validator.Document]) -> None:
    documents.append(
        validator.Document(
            "test",
            {
                "apiVersion": "networking.k8s.io/v1",
                "kind": "NetworkPolicy",
                "metadata": {"name": "aida-extra-forwarder-egress"},
                "spec": {
                    "podSelector": {
                        "matchLabels": {"app.kubernetes.io/name": validator.FORWARDER_NAME}
                    },
                    "policyTypes": ["Egress"],
                    "egress": [
                        {
                            "to": [
                                {
                                    "ipBlock": {
                                        "cidr": "0.0.0.0/0",
                                        "except": [
                                            "10.0.0.0/8",
                                            "172.16.0.0/12",
                                            "192.168.0.0/16",
                                            "169.254.0.0/16",
                                        ],
                                    }
                                }
                            ],
                            "ports": [{"protocol": "TCP", "port": 443}],
                        }
                    ],
                },
            },
        )
    )


def _external_secret_documents() -> list[validator.Document]:
    return [
        *_load_documents(EXTERNAL_SECRETS_DIR / "external-secret.yaml"),
        *_load_documents(EXTERNAL_SECRETS_DIR / "policy-report-forwarder-external-secret.yaml"),
    ]


def _forwarder_external_secret(documents: list[validator.Document]) -> dict[str, Any]:
    return _document(documents, "ExternalSecret", validator.FORWARDER_SECRET)


def _set_external_secret(field: str, value: Any) -> Mutator:
    def mutate(documents: list[validator.Document]) -> None:
        _forwarder_external_secret(documents)["spec"][field] = value

    return mutate


def _set_external_secret_target(field: str, value: Any) -> Mutator:
    def mutate(documents: list[validator.Document]) -> None:
        _forwarder_external_secret(documents)["spec"]["target"][field] = value

    return mutate


def _remove_forwarder_secret_key(key: str) -> Mutator:
    def mutate(documents: list[validator.Document]) -> None:
        data = _forwarder_external_secret(documents)["spec"]["data"]
        data[:] = [item for item in data if item.get("secretKey") != key]

    return mutate


def _add_forwarder_secret_key(documents: list[validator.Document]) -> None:
    _forwarder_external_secret(documents)["spec"]["data"].append(
        {
            "secretKey": "EXTRA_SECRET",
            "remoteRef": {"key": "ai-devsecops/production/extra"},
        }
    )


def _empty_forwarder_remote_key(documents: list[validator.Document]) -> None:
    _forwarder_external_secret(documents)["spec"]["data"][0]["remoteRef"]["key"] = ""


def _duplicate_forwarder_remote_key(documents: list[validator.Document]) -> None:
    data = _forwarder_external_secret(documents)["spec"]["data"]
    data[1]["remoteRef"]["key"] = data[0]["remoteRef"]["key"]


def _set_forwarder_wave(wave: str) -> Mutator:
    def mutate(documents: list[validator.Document]) -> None:
        _forwarder_external_secret(documents)["metadata"]["annotations"][
            "argocd.argoproj.io/sync-wave"
        ] = wave

    return mutate


def _remove_service_secret_key(key: str) -> Mutator:
    def mutate(documents: list[validator.Document]) -> None:
        service_secret = _document(documents, "ExternalSecret", "aida-service-secrets")
        data = service_secret["spec"]["data"]
        data[:] = [item for item in data if item.get("secretKey") != key]

    return mutate


@pytest.mark.parametrize("environment", ["dev", "staging", "production"])
def test_forwarder_component_satisfies_contract(environment: str) -> None:
    validator.validate_policy_report_forwarder(
        _forwarder_documents(include_base_policies=True), environment
    )


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (_set_cron_spec("schedule", ""), "schedule must be a five-field cron"),
        (_set_cron_spec("schedule", "* * *"), "schedule must be a five-field cron"),
        (_set_cron_spec("concurrencyPolicy", "Allow"), "concurrencyPolicy Forbid"),
        (_set_cron_spec("startingDeadlineSeconds", 3600), "startingDeadlineSeconds"),
        (_set_cron_spec("successfulJobsHistoryLimit", 50), "successfulJobsHistoryLimit"),
        (_set_cron_spec("failedJobsHistoryLimit", 0), "failedJobsHistoryLimit"),
        (_set_job_spec("backoffLimit", 10), "backoffLimit"),
        (_set_job_spec("activeDeadlineSeconds", 5000), "activeDeadlineSeconds"),
        (_set_job_spec("activeDeadlineSeconds", 10), "activeDeadlineSeconds"),
    ],
)
def test_forwarder_rejects_unsafe_cronjob_bounds(mutate: Mutator, message: str) -> None:
    documents = _forwarder_documents()
    mutate(documents)
    with pytest.raises(validator.ManifestError, match=message):
        validator.validate_policy_report_forwarder(documents, "staging")


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (_set_container("image", "ghcr.io/jesser0103/ai-devsecops:main"), "digest-pinned"),
        (
            _set_container(
                "command", ["/bin/sh", "-c", "python /app/scripts/forward_policy_reports.py"]
            ),
            "directly with Python",
        ),
        (_set_container("command", ["/app/.venv/bin/python"]), "directly with Python"),
        (_set_container("args", ["--from-cluster"]), "only receive --from-cluster and --strict"),
        (
            _set_container("args", ["--from-cluster", "--strict", "--token", "secret"]),
            "only receive --from-cluster and --strict",
        ),
        (
            _set_container("env", [{"name": "AIDA_API_TOKEN", "value": "secret"}]),
            "credentials must come from the Secret",
        ),
        (
            _set_container("envFrom", [{"secretRef": {"name": "other"}}]),
            "envFrom must reference only Secret",
        ),
        (
            _set_container("envFrom", [{"configMapRef": {"name": "aida-service-config"}}]),
            "envFrom must reference only Secret",
        ),
        (
            _set_container(
                "env",
                [
                    {
                        "name": "AIDA_NAMESPACE",
                        "valueFrom": {"fieldRef": {"fieldPath": "metadata.namespace"}},
                    }
                ],
            ),
            "credentials must come from the Secret",
        ),
        (
            _set_pod_spec("automountServiceAccountToken", True),
            "disable token automount",
        ),
        (
            _set_pod_spec("serviceAccountName", "aida-service"),
            "must use ServiceAccount aida-policy-report-forwarder",
        ),
        (_set_pod_spec("restartPolicy", "Always"), "restartPolicy Never"),
        (
            _set_pod_spec("initContainers", [{"name": "init", "image": "busybox"}]),
            "init containers are not allowed",
        ),
    ],
)
def test_forwarder_rejects_unsafe_container_configuration(mutate: Mutator, message: str) -> None:
    documents = _forwarder_documents()
    mutate(documents)
    with pytest.raises(validator.ManifestError, match=message):
        validator.validate_policy_report_forwarder(documents, "dev")


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (_remove_source("serviceAccountToken"), "token, CA, and namespace sources"),
        (_remove_source("configMap"), "token, CA, and namespace sources"),
        (_remove_source("downwardAPI"), "token, CA, and namespace sources"),
        (_add_secret_source, "token, CA, and namespace sources"),
        (_set_token_expiration(0), "token projection must be bounded"),
        (_set_token_expiration(172800), "token projection must be bounded"),
        (_set_sa_mount_read_only(False), "mounted read-only"),
        (_add_secret_volume, "projected ServiceAccount data or bounded emptyDir"),
        (_unbounded_empty_dir, "sizeLimit"),
    ],
)
def test_forwarder_rejects_weak_projected_token_volume(mutate: Mutator, message: str) -> None:
    documents = _forwarder_documents()
    mutate(documents)
    with pytest.raises(validator.ManifestError, match=message):
        validator.validate_policy_report_forwarder(documents, "staging")


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (_set_role_rule("verbs", ["get", "list", "watch"]), "only get/list"),
        (_set_role_rule("verbs", ["get", "list", "create"]), "only get/list"),
        (_set_role_rule("resources", ["policyreports", "secrets"]), "only get/list"),
        (_set_role_rule("apiGroups", ["", "wgpolicyk8s.io"]), "only get/list"),
        (_append_rule, "exactly one rule"),
        (_binding_wrong_subject, "must bind ServiceAccount"),
        (_binding_cluster_role, "namespaced forwarder Role"),
        (_add_cluster_role_binding, "cluster-scoped RoleBinding"),
        (_add_extra_role_binding, "only the forwarder RoleBinding"),
        (
            _set_container("image", "ghcr.io/jesser0103/ai-devsecops:main"),
            "digest-pinned",
        ),
    ],
)
def test_forwarder_rejects_overbroad_rbac(mutate: Mutator, message: str) -> None:
    documents = _forwarder_documents()
    mutate(documents)
    with pytest.raises(validator.ManifestError, match=message):
        validator.validate_policy_report_forwarder(documents, "production")


def test_forwarder_rejects_service_account_automount() -> None:
    documents = _forwarder_documents()
    service_account = _document(documents, "ServiceAccount", validator.FORWARDER_NAME)
    service_account["automountServiceAccountToken"] = True
    with pytest.raises(validator.ManifestError, match="disable token automount"):
        validator.validate_policy_report_forwarder(documents, "staging")


def test_forwarder_rejects_missing_rbac_objects() -> None:
    documents = _forwarder_documents()
    documents[:] = [
        document
        for document in documents
        if not (
            document.value.get("kind") == "Role"
            and document.value.get("metadata", {}).get("name") == validator.FORWARDER_NAME
        )
    ]
    with pytest.raises(validator.ManifestError, match="expected one Role"):
        validator.validate_policy_report_forwarder(documents, "staging")


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (_set_kube_api_cidr("10.0.0.0/8"), "single host route"),
        (_set_kube_api_cidr("0.0.0.0/0"), "single host route"),
        (_set_kube_api_cidr("169.254.169.254/32"), "metadata address range"),
        (_set_kube_api_cidr("8.8.8.8/32"), "single private host route"),
        (_set_kube_api_cidr("10.96.0.1/24"), "invalid Kubernetes API egress CIDR"),
        (_add_kube_api_exception, "cidr-only ipBlock peers without exceptions"),
        (_set_kube_api_cidr("fd00::1/128"), "single private host route"),
        (_add_api_service_port, "API service egress must allow only TCP 8080"),
        (_set_dns_port(5353), "DNS egress must allow only UDP/TCP 53"),
        (_remove_rule("namespaceSelector"), "exactly DNS, API service, and Kubernetes API"),
        (_remove_rule("podSelector"), "exactly DNS, API service, and Kubernetes API"),
        (_remove_rule("ipBlock"), "exactly DNS, API service, and Kubernetes API"),
        (_set_policy_types(["Egress", "Ingress"]), "egress-only"),
        (_change_network_policy_selector, "select only the forwarder pods"),
        (_set_pod_label("app.kubernetes.io/part-of", "ai-devsecops"), "aida-app-egress"),
        (_add_matching_network_policy, "selected by another NetworkPolicy"),
    ],
)
def test_forwarder_rejects_overbroad_network_egress(mutate: Mutator, message: str) -> None:
    documents = _forwarder_documents(include_base_policies=True)
    mutate(documents)
    with pytest.raises(validator.ManifestError, match=message):
        validator.validate_policy_report_forwarder(documents, "staging")


def test_forwarder_rejects_extra_egress_rule() -> None:
    documents = _forwarder_documents()
    policy = _network_policy(documents)
    policy["spec"]["egress"].append(
        {
            "to": [{"ipBlock": {"cidr": "1.1.1.1/32"}}],
            "ports": [{"protocol": "TCP", "port": 443}],
        }
    )
    with pytest.raises(
        validator.ManifestError, match="exactly DNS, API service, and Kubernetes API"
    ):
        validator.validate_policy_report_forwarder(documents, "staging")


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (_remove_api_forwarder_rule, "allow exactly one ingress rule"),
        (
            _set_api_forwarder_ports([{"protocol": "TCP", "port": 80}]),
            "allow only TCP 8080 from forwarder pods",
        ),
        (_add_api_forwarder_port, "allow only TCP 8080 from forwarder pods"),
        (_change_api_forwarder_peer_name, "allow exactly one ingress rule"),
        (
            _add_api_forwarder_namespace_selector,
            "allow exactly one ingress rule",
        ),
    ],
)
def test_forwarder_requires_narrow_api_ingress_rule(mutate: Mutator, message: str) -> None:
    documents = _forwarder_documents()
    mutate(documents)
    with pytest.raises(validator.ManifestError, match=message):
        validator.validate_policy_report_forwarder(documents, "staging")


def test_production_external_secrets_satisfy_contract() -> None:
    validator.validate_secrets(_external_secret_documents(), "production")


@pytest.mark.parametrize("environment", ["dev", "staging"])
def test_non_production_rejects_external_secrets(environment: str) -> None:
    with pytest.raises(validator.ManifestError, match="wired only in production"):
        validator.validate_secrets(_external_secret_documents(), environment)


def test_plaintext_secrets_are_rejected() -> None:
    documents = _external_secret_documents()
    documents.append(
        validator.Document(
            "test",
            {
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": {"name": "aida-policy-report-forwarder"},
                "stringData": {"AIDA_API_TOKEN": "plaintext"},
            },
        )
    )
    with pytest.raises(validator.ManifestError, match="plaintext Secret"):
        validator.validate_secrets(documents, "dev")


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (
            _remove_forwarder_secret_key("AIDA_API_TOKEN"),
            "must map only AIDA_API_URL",
        ),
        (
            _remove_forwarder_secret_key("AIDA_TENANT"),
            "must map only AIDA_API_URL",
        ),
        (_add_forwarder_secret_key, "must map only AIDA_API_URL"),
        (
            _set_external_secret_target("name", "other-secret"),
            "must own aida-policy-report-forwarder",
        ),
        (
            _set_external_secret("secretStoreRef", {"kind": "SecretStore", "name": "local"}),
            "ClusterSecretStore aida-secrets",
        ),
        (_set_external_secret("refreshInterval", "0s"), "refresh credentials"),
        (
            _set_external_secret_target("deletionPolicy", "Delete"),
            "retain it on deletion",
        ),
        (_empty_forwarder_remote_key, "need secretKey and remoteRef.key"),
        (_duplicate_forwarder_remote_key, "distinct remote keys"),
        (_set_forwarder_wave("-1"), "wave -2"),
        (
            _remove_service_secret_key("SECURITY_SERVICE_JWT_SECRET"),
            "SECURITY_SERVICE_JWT_SECRET",
        ),
    ],
)
def test_production_rejects_weak_external_secret_mappings(mutate: Mutator, message: str) -> None:
    documents = _external_secret_documents()
    mutate(documents)
    with pytest.raises(validator.ManifestError, match=message):
        validator.validate_secrets(documents, "production")


def test_production_requires_both_external_secrets() -> None:
    documents = _load_documents(
        EXTERNAL_SECRETS_DIR / "policy-report-forwarder-external-secret.yaml"
    )
    with pytest.raises(validator.ManifestError, match="expected ExternalSecrets"):
        validator.validate_secrets(documents, "production")


def test_production_rejects_unexpected_external_secret() -> None:
    documents = _external_secret_documents()
    documents[1].value["metadata"]["name"] = "aida-unexpected"
    with pytest.raises(validator.ManifestError, match="must be named aida-service-secrets"):
        validator.validate_secrets(documents, "production")


COMPONENT_ROOT = REPO / "deploy" / "kubernetes" / "components"
OVERLAY_ROOT = REPO / "deploy" / "kubernetes" / "overlays"
COMPONENT_FILES = {
    "offsite-backup": (
        "serviceaccount.yaml",
        "networkpolicy.yaml",
        "cronjob.yaml",
    ),
    "restore-drill": (
        "serviceaccount.yaml",
        "networkpolicy.yaml",
        "scratch-postgres.yaml",
        "cronjob.yaml",
    ),
    "artifact-retention": (
        "serviceaccount.yaml",
        "cronjob.yaml",
    ),
}


def _component_docs(name: str) -> list[validator.Document]:
    documents: list[validator.Document] = []
    for filename in COMPONENT_FILES[name]:
        documents.extend(_load_documents(COMPONENT_ROOT / name / filename))
    return documents


def _doc_by_kind(documents: list[validator.Document], kind: str, name: str) -> dict[str, Any]:
    return _document(documents, kind, name)


def _ingress_documents(environment: str) -> list[validator.Document]:
    return _load_documents(OVERLAY_ROOT / environment / "ingress.yaml")


def _ingress_annotations(documents: list[validator.Document]) -> dict[str, Any]:
    ingress = _document(documents, "Ingress", "aida-api")
    return ingress["metadata"]["annotations"]


def _delete_ingress_annotation(key: str) -> Mutator:
    def mutate(documents: list[validator.Document]) -> None:
        _ingress_annotations(documents).pop(key, None)

    return mutate


def _set_ingress_annotation(key: str, value: Any) -> Mutator:
    def mutate(documents: list[validator.Document]) -> None:
        _ingress_annotations(documents)[key] = value

    return mutate


@pytest.mark.parametrize("environment", ["staging", "production"])
def test_ingress_rate_limit_annotations_satisfy_contract(environment: str) -> None:
    validator.validate_ingress(_ingress_documents(environment), environment)


@pytest.mark.parametrize(
    ("key", "value", "message"),
    [
        (
            "nginx.ingress.kubernetes.io/limit-rps",
            "1001",
            "limit-rps must be a bounded positive integer \\(1-1000\\)",
        ),
        (
            "nginx.ingress.kubernetes.io/limit-rps",
            "0",
            "limit-rps must be a bounded positive integer \\(1-1000\\)",
        ),
        (
            "nginx.ingress.kubernetes.io/limit-rps",
            "-5",
            "limit-rps must be a bounded positive integer \\(1-1000\\)",
        ),
        (
            "nginx.ingress.kubernetes.io/limit-rps",
            "unlimited",
            "limit-rps must be a bounded positive integer \\(1-1000\\)",
        ),
        (
            "nginx.ingress.kubernetes.io/limit-burst-multiplier",
            "21",
            "limit-burst-multiplier must be a bounded positive integer \\(1-20\\)",
        ),
        (
            "nginx.ingress.kubernetes.io/limit-burst-multiplier",
            "0",
            "limit-burst-multiplier must be a bounded positive integer \\(1-20\\)",
        ),
        (
            "nginx.ingress.kubernetes.io/limit-connections",
            "1001",
            "limit-connections must be a bounded positive integer \\(1-1000\\)",
        ),
        (
            "nginx.ingress.kubernetes.io/limit-connections",
            "0",
            "limit-connections must be a bounded positive integer \\(1-1000\\)",
        ),
        (
            "nginx.ingress.kubernetes.io/limit-whitelist",
            "10.0.0.0/8",
            "limit-whitelist",
        ),
    ],
)
def test_ingress_rejects_missing_or_unbounded_rate_limits(
    key: str, value: Any, message: str
) -> None:
    documents = _ingress_documents("staging")
    _set_ingress_annotation(key, value)(documents)
    with pytest.raises(validator.ManifestError, match=message):
        validator.validate_ingress(documents, "staging")


@pytest.mark.parametrize(
    "key",
    [
        "nginx.ingress.kubernetes.io/limit-req-status-code",
        "nginx.ingress.kubernetes.io/limit-conn-status-code",
    ],
)
def test_ingress_rejects_ignored_status_code_annotations(key: str) -> None:
    documents = _ingress_documents("staging")
    _set_ingress_annotation(key, "429")(documents)
    with pytest.raises(
        validator.ManifestError,
        match="is ignored by ingress-nginx; configure the controller ConfigMap",
    ):
        validator.validate_ingress(documents, "staging")


@pytest.mark.parametrize(
    ("key", "message"),
    [
        (
            "nginx.ingress.kubernetes.io/limit-rps",
            "limit-rps must be a bounded positive integer \\(1-1000\\)",
        ),
        (
            "nginx.ingress.kubernetes.io/limit-burst-multiplier",
            "limit-burst-multiplier must be a bounded positive integer \\(1-20\\)",
        ),
        (
            "nginx.ingress.kubernetes.io/limit-connections",
            "limit-connections must be a bounded positive integer \\(1-1000\\)",
        ),
    ],
)
def test_ingress_rejects_missing_rate_limit_annotations(key: str, message: str) -> None:
    documents = _ingress_documents("production")
    _delete_ingress_annotation(key)(documents)
    with pytest.raises(validator.ManifestError, match=message):
        validator.validate_ingress(documents, "production")


def _backup_documents() -> list[validator.Document]:
    return [
        *_load_documents(COMPONENT_ROOT / "postgres" / "postgres-backup-cronjob.yaml"),
        *_load_documents(COMPONENT_ROOT / "postgres" / "postgres-backup-pvc.yaml"),
    ]


def _backup_script(documents: list[validator.Document]) -> str:
    container = _document(documents, "CronJob", "aida-postgres-backup")["spec"]["jobTemplate"][
        "spec"
    ]["template"]["spec"]["containers"][0]
    command = container["command"]
    assert command[0] == "/bin/sh" and command[1] == "-c"
    assert isinstance(command[2], str)
    return command[2]


def _replace_backup_script(old: str, new: str) -> Mutator:
    def mutate(documents: list[validator.Document]) -> None:
        container = _document(documents, "CronJob", "aida-postgres-backup")["spec"]["jobTemplate"][
            "spec"
        ]["template"]["spec"]["containers"][0]
        script = _backup_script(documents)
        assert old in script
        container["command"][2] = script.replace(old, new)

    return mutate


@pytest.mark.parametrize("environment", ["dev", "staging"])
def test_postgres_backup_writes_verifies_and_prunes_sidecars(environment: str) -> None:
    validator.validate_backups(_backup_documents(), environment)


@pytest.mark.parametrize(
    "mutate",
    [
        _replace_backup_script("sha256sum -c", "sha256sum"),
        _replace_backup_script("aida-*.dump.sha256", "aida-*.sha256"),
        _replace_backup_script('sha256sum "aida-${timestamp}.dump"', "true"),
    ],
)
def test_backup_rejects_missing_checksum_sidecar_contract(mutate: Mutator) -> None:
    documents = _backup_documents()
    mutate(documents)
    with pytest.raises(
        validator.ManifestError,
        match="must write, verify, and prune .sha256 sidecars",
    ):
        validator.validate_backups(documents, "staging")


def test_backup_rejects_leaving_partial_archive_on_failure() -> None:
    documents = _backup_documents()
    _replace_backup_script('rm -f "$file" "${file}.sha256"', "true")(documents)
    with pytest.raises(
        validator.ManifestError,
        match="must remove partial archives on failure",
    ):
        validator.validate_backups(documents, "staging")


def test_opt_in_components_satisfy_contracts() -> None:
    validator.validate_opt_in_components(REPO / "deploy" / "kubernetes")
    validator.validate_offsite_backup_component(_component_docs("offsite-backup"))
    validator.validate_restore_drill_component(_component_docs("restore-drill"))
    validator.validate_artifact_retention_component(_component_docs("artifact-retention"))


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (
            lambda docs: _doc_by_kind(docs, "CronJob", "aida-offsite-backup")["spec"][
                "jobTemplate"
            ]["spec"]["template"]["spec"]["containers"][0].update(
                {"envFrom": [{"configMapRef": {"name": "aida-offsite-secrets"}}]}
            ),
            "envFrom must reference only Secret aida-offsite-secrets",
        ),
        (
            lambda docs: _doc_by_kind(docs, "NetworkPolicy", "aida-offsite-backup-egress")["spec"][
                "egress"
            ][2]["to"][0]["ipBlock"]["except"].remove("10.0.0.0/8"),
            "public HTTPS rule must exclude 10.0.0.0/8",
        ),
        (
            lambda docs: _doc_by_kind(docs, "NetworkPolicy", "aida-offsite-backup-egress")["spec"][
                "egress"
            ].append(
                {
                    "to": [{"ipBlock": {"cidr": "1.1.1.1/32"}}],
                    "ports": [{"protocol": "TCP", "port": 443}],
                }
            ),
            "exactly DNS, object-store, and public HTTPS rules",
        ),
        (
            lambda docs: _doc_by_kind(docs, "CronJob", "aida-offsite-backup")["spec"][
                "jobTemplate"
            ]["spec"]["template"]["spec"]["volumes"][0]["persistentVolumeClaim"].update(
                {"readOnly": False}
            ),
            "must mount PVC aida-postgres-backups read-only",
        ),
        (
            lambda docs: _doc_by_kind(docs, "CronJob", "aida-offsite-backup")["spec"][
                "jobTemplate"
            ]["spec"]["template"]["spec"]["volumes"][1]["emptyDir"].pop("sizeLimit"),
            "bounded sizeLimit",
        ),
        (
            lambda docs: _doc_by_kind(docs, "CronJob", "aida-offsite-backup")["spec"][
                "jobTemplate"
            ]["spec"]["template"]["metadata"]["labels"].update(
                {"app.kubernetes.io/part-of": "ai-devsecops"}
            ),
            "keep the offsite Job out of aida-app-egress",
        ),
        (
            lambda docs: _doc_by_kind(docs, "CronJob", "aida-offsite-backup")["spec"][
                "jobTemplate"
            ]["spec"]["template"]["spec"]["containers"][0].update(
                {"args": ["offsite-backup", "--archive-dir", "/tmp"]}
            ),
            "must run the module offsite-backup",
        ),
        (
            lambda docs: _doc_by_kind(docs, "CronJob", "aida-offsite-backup")["spec"][
                "jobTemplate"
            ]["spec"]["template"]["spec"]["containers"][0]["env"].append(
                {"name": "OFFSITE_BACKUP_ENCRYPTION_KEY", "value": "not-a-secret"}
            ),
            "env may contain only HOME and AWS_EC2_METADATA_DISABLED",
        ),
        (
            lambda docs: _doc_by_kind(docs, "CronJob", "aida-offsite-backup")["metadata"][
                "annotations"
            ].update({"argocd.argoproj.io/sync-wave": "2"}),
            "must be applied in wave 1",
        ),
        (
            lambda docs: _doc_by_kind(docs, "CronJob", "aida-offsite-backup")["spec"].update(
                {"concurrencyPolicy": "Allow"}
            ),
            "concurrencyPolicy Forbid",
        ),
    ],
)
def test_offsite_component_rejects_unsafe_changes(mutate: Mutator, message: str) -> None:
    documents = _component_docs("offsite-backup")
    mutate(documents)
    with pytest.raises(validator.ManifestError, match=message):
        validator.validate_offsite_backup_component(documents)


def _replace_restore_script(old: str, new: str) -> Mutator:
    def mutate(documents: list[validator.Document]) -> None:
        container = _doc_by_kind(documents, "CronJob", "aida-restore-drill")["spec"]["jobTemplate"][
            "spec"
        ]["template"]["spec"]["containers"][0]
        script = container["args"][0]
        assert isinstance(script, str) and old in script
        container["args"][0] = script.replace(old, new)

    return mutate


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (
            lambda docs: _doc_by_kind(docs, "NetworkPolicy", "aida-restore-drill-egress")["spec"][
                "egress"
            ].append(
                {
                    "to": [
                        {
                            "podSelector": {
                                "matchLabels": {"app.kubernetes.io/name": "aida-postgres"}
                            }
                        }
                    ],
                    "ports": [{"protocol": "TCP", "port": 5432}],
                }
            ),
            "drill egress must allow only DNS and the scratch PostgreSQL Service",
        ),
        (
            lambda docs: _doc_by_kind(docs, "NetworkPolicy", "aida-restore-scratch-ingress")[
                "spec"
            ]["ingress"][0].update({"from": [{"podSelector": {}}]}),
            "only aida-restore-drill pods may reach the scratch PostgreSQL Service",
        ),
        (
            lambda docs: _doc_by_kind(docs, "Deployment", "aida-restore-scratch")["spec"][
                "template"
            ]["spec"]["containers"][0].update({"image": "postgres:16-alpine"}),
            "scratch PostgreSQL image must be digest-pinned",
        ),
        (
            lambda docs: _doc_by_kind(docs, "Deployment", "aida-restore-scratch")["spec"][
                "template"
            ]["spec"]["containers"][0]["env"][1].update({"value": "plaintext"}),
            "POSTGRES_PASSWORD must come from Secret aida-restore-drill-secrets",
        ),
        (
            lambda docs: _doc_by_kind(docs, "Deployment", "aida-restore-scratch")["spec"][
                "template"
            ]["spec"]["volumes"][0]["emptyDir"].pop("sizeLimit"),
            "bounded sizeLimit",
        ),
        (
            _replace_restore_script(
                "exec security-admin restore-drill",
                "exec env aida-postgres=1 security-admin restore-drill",
            ),
            "never target the live database",
        ),
        (
            lambda docs: _doc_by_kind(docs, "CronJob", "aida-restore-drill")["spec"]["jobTemplate"][
                "spec"
            ]["template"]["spec"]["containers"][0]["env"][0].update(
                {
                    "valueFrom": {
                        "secretKeyRef": {
                            "name": "aida-service-secrets",
                            "key": "WRONG_KEY",
                        }
                    }
                }
            ),
            "SECURITY_SERVICE_DATABASE_URL must come from Secret aida-service-secrets",
        ),
        (
            lambda docs: _doc_by_kind(docs, "CronJob", "aida-restore-drill")["spec"]["jobTemplate"][
                "spec"
            ]["template"]["spec"]["volumes"][0]["persistentVolumeClaim"].update(
                {"readOnly": False}
            ),
            "must mount PVC aida-postgres-backups read-only",
        ),
    ],
)
def test_restore_component_rejects_unsafe_changes(mutate: Mutator, message: str) -> None:
    documents = _component_docs("restore-drill")
    mutate(documents)
    with pytest.raises(validator.ManifestError, match=message):
        validator.validate_restore_drill_component(documents)


def _retention_args(documents: list[validator.Document]) -> list[str]:
    container = _doc_by_kind(documents, "CronJob", "aida-artifact-retention")["spec"][
        "jobTemplate"
    ]["spec"]["template"]["spec"]["containers"][0]
    args = container["args"]
    assert isinstance(args, list)
    return args


def _set_retention_args(args: list[str]) -> Mutator:
    def mutate(documents: list[validator.Document]) -> None:
        container = _doc_by_kind(documents, "CronJob", "aida-artifact-retention")["spec"][
            "jobTemplate"
        ]["spec"]["template"]["spec"]["containers"][0]
        container["args"] = args

    return mutate


def _enable_retention_live(approved: bool = True) -> Mutator:
    def mutate(documents: list[validator.Document]) -> None:
        cronjob = _doc_by_kind(documents, "CronJob", "aida-artifact-retention")
        annotations = cronjob["metadata"]["annotations"]
        annotations["security.aida.io/retention-mode"] = "live"
        if approved:
            annotations["security.aida.io/retention-live-delete"] = "approved"
        container = cronjob["spec"]["jobTemplate"]["spec"]["template"]["spec"]["containers"][0]
        container["args"] = [arg for arg in container["args"] if arg != "--dry-run"]

    return mutate


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (
            _set_retention_args(
                ["prune-artifacts", "--retention-days", "30", "--batch-size", "200"]
            ),
            "retention-mode dry-run requires the --dry-run flag",
        ),
        (
            _enable_retention_live(approved=False),
            "live retention requires security.aida.io/retention-live-delete: approved",
        ),
        (
            lambda docs: _doc_by_kind(docs, "CronJob", "aida-artifact-retention")["metadata"][
                "annotations"
            ].pop("security.aida.io/retention-mode"),
            "retention-mode must be dry-run or live",
        ),
        (
            _set_retention_args(
                ["prune-artifacts", "--retention-days", "30", "--batch-size", "1001", "--dry-run"]
            ),
            "requires --batch-size between 1 and 1000",
        ),
        (
            _set_retention_args(
                ["prune-artifacts", "--retention-days", "0", "--batch-size", "200", "--dry-run"]
            ),
            "requires --retention-days between 1 and 3650",
        ),
        (
            _set_retention_args(
                [
                    "prune-artifacts",
                    "--retention-days",
                    "30",
                    "--tenant",
                    "Bad Tenant",
                    "--batch-size",
                    "200",
                    "--dry-run",
                ]
            ),
            "tenant filter must be a bounded lowercase slug",
        ),
        (
            lambda docs: _doc_by_kind(docs, "CronJob", "aida-artifact-retention")["spec"][
                "jobTemplate"
            ]["spec"]["template"]["spec"]["volumes"].append(
                {"name": "backups", "persistentVolumeClaim": {"claimName": "aida-postgres-backups"}}
            ),
            "must not mount the backup PVC",
        ),
        (
            lambda docs: _doc_by_kind(docs, "CronJob", "aida-artifact-retention")["spec"][
                "jobTemplate"
            ]["spec"]["template"]["metadata"]["labels"].update(
                {"app.kubernetes.io/part-of": "ai-devsecops-backup"}
            ),
            "pod labels must use aida-artifact-retention retention under ai-devsecops",
        ),
        (
            lambda docs: _doc_by_kind(docs, "CronJob", "aida-artifact-retention")["spec"][
                "jobTemplate"
            ]["spec"]["template"]["spec"]["containers"][0].update(
                {
                    "envFrom": [
                        {"configMapRef": {"name": "aida-service-config"}},
                        {"secretRef": {"name": "aida-offsite-secrets"}},
                    ]
                }
            ),
            (
                "envFrom must reference only ConfigMap aida-service-config and Secret "
                "aida-service-secrets"
            ),
        ),
    ],
)
def test_retention_component_rejects_unsafe_changes(mutate: Mutator, message: str) -> None:
    documents = _component_docs("artifact-retention")
    mutate(documents)
    with pytest.raises(validator.ManifestError, match=message):
        validator.validate_artifact_retention_component(documents)


def test_retention_component_accepts_reviewed_live_mode_and_tenant_filter() -> None:
    documents = _component_docs("artifact-retention")
    _enable_retention_live(approved=True)(documents)
    _set_retention_args(
        [
            "prune-artifacts",
            "--retention-days",
            "45",
            "--tenant",
            "acme",
            "--batch-size",
            "200",
        ]
    )(documents)
    validator.validate_artifact_retention_component(documents)


@pytest.mark.parametrize("environment", ["dev", "staging", "production"])
def test_default_overlays_do_not_include_opt_in_components(environment: str) -> None:
    kustomization = yaml.safe_load(
        (OVERLAY_ROOT / environment / "kustomization.yaml").read_text(encoding="utf-8")
    )
    components = kustomization.get("components", [])
    assert isinstance(components, list)
    for name in ("offsite-backup", "restore-drill", "artifact-retention"):
        assert not any(name in str(entry) for entry in components)


def test_production_rejects_every_opt_in_component_resource() -> None:
    for name in ("offsite-backup", "restore-drill", "artifact-retention"):
        for filename in COMPONENT_FILES[name]:
            for document in _load_documents(COMPONENT_ROOT / name / filename):
                with pytest.raises(
                    validator.ManifestError,
                    match="production: .* is not allowed",
                ):
                    validator.validate_production_exclusions([document])
