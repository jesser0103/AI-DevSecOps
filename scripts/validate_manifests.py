#!/usr/bin/env python3
"""Validate the Phase 5 Kubernetes, Kyverno, and Argo CD manifests.

The checks are intentionally structural. Schema validation is performed by
kubeconform in CI; this script enforces the project-specific security contract
that a generic schema cannot express.
"""

from __future__ import annotations

import argparse
import ipaddress
import re
import subprocess
import sys
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

APP_IMAGE = "ghcr.io/jesser0103/AI-DevSecOps".lower()
DIGEST_IMAGE = re.compile(r"^[^\s@]+@sha256:[0-9a-f]{64}$")
WORKLOAD_KINDS = {"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob"}
POLICY_KINDS = {"ValidatingPolicy", "ImageValidatingPolicy"}
LINK_LOCAL_CIDR = ipaddress.ip_network("169.254.0.0/16")
PRIVATE_CIDRS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)
FORWARDER_NAME = "aida-policy-report-forwarder"
FORWARDER_NETWORK_POLICY = "aida-policy-report-forwarder-egress"
API_INGRESS_NETWORK_POLICY = "aida-api-ingress"
FORWARDER_SECRET = "aida-policy-report-forwarder"
FORWARDER_SECRET_KEYS = ("AIDA_API_URL", "AIDA_TENANT", "AIDA_API_TOKEN")
FORWARDER_SCRIPT = "/app/scripts/forward_policy_reports.py"
FORWARDER_PYTHON = re.compile(r"^(?:/app/\.venv/bin/)?python(?:3(?:\.[0-9]+)?)?$")
SERVICE_SECRET_KEYS = (
    "SECURITY_SERVICE_DATABASE_URL",
    "SECURITY_SERVICE_JWT_SECRET",
    "SECURITY_SERVICE_METRICS_TOKEN",
)


class ManifestError(RuntimeError):
    """Raised when a manifest violates the deployment contract."""


@dataclass(frozen=True)
class Document:
    path: str
    value: dict[str, Any]


def run_kustomize(kustomize: str, path: Path) -> str:
    result = subprocess.run(
        [kustomize, "build", str(path)],
        check=False,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        raise ManifestError(f"kustomize build failed for {path}:\n{result.stderr.strip()}")
    return result.stdout


def load_documents(text: str, source: str) -> list[Document]:
    documents: list[Document] = []
    for item in yaml.safe_load_all(text):
        if not isinstance(item, dict) or not item:
            continue
        documents.append(Document(source, item))
    return documents


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ManifestError(message)


def metadata(document: Document) -> dict[str, Any]:
    value = document.value.get("metadata")
    return value if isinstance(value, dict) else {}


def one_named(documents: Iterable[Document], kind: str, name: str, message: str) -> Document:
    matches = [
        document
        for document in documents
        if document.value.get("kind") == kind and metadata(document).get("name") == name
    ]
    require(len(matches) == 1, message)
    return matches[0]


def annotations(document: Document) -> dict[str, Any]:
    value = metadata(document).get("annotations")
    return value if isinstance(value, dict) else {}


def workload_pod_spec(document: Document) -> dict[str, Any] | None:
    kind = document.value.get("kind")
    if kind not in WORKLOAD_KINDS:
        return None
    spec = document.value.get("spec")
    if not isinstance(spec, dict):
        return None
    if kind == "CronJob":
        job_template = spec.get("jobTemplate")
        if not isinstance(job_template, dict):
            return None
        job_spec = job_template.get("spec")
        if not isinstance(job_spec, dict):
            return None
        template = job_spec.get("template")
    else:
        template = spec.get("template")
    if not isinstance(template, dict):
        return None
    pod_spec = template.get("spec")
    return pod_spec if isinstance(pod_spec, dict) else None


def containers(pod_spec: dict[str, Any]) -> Iterator[tuple[dict[str, Any], bool]]:
    for key, is_init in (("containers", False), ("initContainers", True)):
        values = pod_spec.get(key, [])
        if isinstance(values, list):
            for value in values:
                if isinstance(value, dict):
                    yield value, is_init


def all_container_images(documents: Iterable[Document]) -> Iterator[tuple[str, str]]:
    for document in documents:
        pod_spec = workload_pod_spec(document)
        if pod_spec is None:
            continue
        name = metadata(document).get("name", "<unnamed>")
        for container, _ in containers(pod_spec):
            image = container.get("image")
            if isinstance(image, str):
                yield name, image


def expect_digest_pinned(name: str, image: str) -> None:
    require(
        bool(DIGEST_IMAGE.match(image)),
        f"{name}: image is not pinned by sha256 digest: {image}",
    )


def validate_kubernetes(documents: list[Document], environment: str) -> None:
    namespace_suffix = "prod" if environment == "production" else environment
    namespace = f"ai-devsecops-{namespace_suffix}"
    namespaces = [d for d in documents if d.value.get("kind") == "Namespace"]
    require(len(namespaces) == 1, f"{environment}: expected exactly one Namespace")
    require(
        metadata(namespaces[0]).get("name") == namespace,
        f"{environment}: Namespace must be {namespace}",
    )
    labels = metadata(namespaces[0]).get("labels", {})
    if environment == "production":
        require(
            labels.get("pod-security.kubernetes.io/enforce") == "restricted",
            "production: Namespace must enforce the restricted Pod Security Standard",
        )
    else:
        require(
            "pod-security.kubernetes.io/enforce" not in labels,
            f"{environment}: audit environments must not enforce Pod Security admission",
        )
        require(
            labels.get("pod-security.kubernetes.io/audit") == "restricted",
            f"{environment}: Namespace must audit the restricted Pod Security Standard",
        )

    for name, image in all_container_images(documents):
        expect_digest_pinned(name, image)

    for document in documents:
        pod_spec = workload_pod_spec(document)
        if pod_spec is None:
            continue
        name = metadata(document).get("name", "<unnamed>")
        pod_security = pod_spec.get("securityContext", {})
        require(
            isinstance(pod_security, dict),
            f"{name}: pod securityContext is required",
        )
        require(
            pod_security.get("runAsNonRoot") is True,
            f"{name}: pod must run as non-root",
        )
        require(
            pod_security.get("seccompProfile", {}).get("type") == "RuntimeDefault",
            f"{name}: pod must use the RuntimeDefault seccomp profile",
        )
        require(
            pod_spec.get("automountServiceAccountToken") is False,
            f"{name}: service account token must not be automounted",
        )
        require(
            not pod_spec.get("hostNetwork")
            and not pod_spec.get("hostPID")
            and not pod_spec.get("hostIPC"),
            f"{name}: host namespaces are not allowed",
        )
        for volume in pod_spec.get("volumes", []):
            if isinstance(volume, dict):
                require("hostPath" not in volume, f"{name}: hostPath volumes are not allowed")
        for container, _ in containers(pod_spec):
            container_name = f"{name}/{container.get('name', '<unnamed>')}"
            security = container.get("securityContext", {})
            require(
                isinstance(security, dict),
                f"{container_name}: container securityContext is required",
            )
            require(
                security.get("allowPrivilegeEscalation") is False,
                f"{container_name}: allowPrivilegeEscalation must be false",
            )
            require(
                security.get("privileged") is not True,
                f"{container_name}: privileged containers are not allowed",
            )
            require(
                security.get("readOnlyRootFilesystem") is True,
                f"{container_name}: root filesystem must be read-only",
            )
            capabilities = security.get("capabilities", {})
            require(
                isinstance(capabilities, dict) and "ALL" in capabilities.get("drop", []),
                f"{container_name}: all capabilities must be dropped",
            )
            resources = container.get("resources", {})
            require(
                isinstance(resources, dict)
                and all(
                    isinstance(resources.get(section), dict)
                    and resources[section].get("cpu")
                    and resources[section].get("memory")
                    for section in ("requests", "limits")
                ),
                f"{container_name}: CPU and memory requests and limits are required",
            )
        if environment != "dev" and document.value.get("kind") not in {"Job", "CronJob"}:
            for container, is_init in containers(pod_spec):
                if is_init:
                    continue
                container_name = f"{name}/{container.get('name', '<unnamed>')}"
                require(
                    "livenessProbe" in container and "readinessProbe" in container,
                    f"{container_name}: liveness and readiness probes are required",
                )

    policy_docs = [d for d in documents if d.value.get("kind") == "NetworkPolicy"]
    require(
        any(
            d.value.get("spec", {}).get("podSelector") == {}
            and {"Ingress", "Egress"} <= set(d.value.get("spec", {}).get("policyTypes", []))
            for d in policy_docs
        ),
        f"{environment}: default-deny NetworkPolicy is required",
    )
    require(
        len(policy_docs) >= 4,
        f"{environment}: default-deny plus ingress and egress policies are required",
    )


def validate_worker_metrics_privacy(documents: list[Document], environment: str) -> None:
    policy = one_named(
        documents,
        "NetworkPolicy",
        "aida-worker-ingress",
        f"{environment}: NetworkPolicy aida-worker-ingress is required",
    )
    spec = policy.value.get("spec", {})
    require(
        spec.get("podSelector") == {"matchLabels": {"app.kubernetes.io/name": "aida-worker"}},
        f"{environment}: aida-worker-ingress must select only aida-worker pods",
    )
    require(
        spec.get("policyTypes") == ["Ingress"],
        f"{environment}: aida-worker-ingress must be an ingress-only policy",
    )
    ingress = spec.get("ingress")
    require(
        isinstance(ingress, list) and len(ingress) == 1,
        f"{environment}: aida-worker-ingress must have exactly one ingress rule",
    )
    rule = ingress[0]
    require(
        isinstance(rule, dict) and set(rule) == {"from", "ports"},
        f"{environment}: aida-worker-ingress rule may contain only from and ports",
    )
    require(
        rule.get("from")
        == [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "monitoring"}}}],
        f"{environment}: worker metrics may be reached only from namespace monitoring",
    )
    require(
        rule.get("ports") == [{"protocol": "TCP", "port": 9101}],
        f"{environment}: worker metrics may be reached only on TCP 9101",
    )
    service = one_named(
        documents,
        "Service",
        "aida-worker-metrics",
        f"{environment}: Service aida-worker-metrics is required",
    )
    service_spec = service.value.get("spec", {})
    require(
        service_spec.get("type") == "ClusterIP"
        and not service_spec.get("externalIPs")
        and not service_spec.get("loadBalancerIP"),
        f"{environment}: aida-worker-metrics must stay a ClusterIP Service",
    )
    ports = service_spec.get("ports")
    require(
        isinstance(ports, list)
        and len(ports) == 1
        and ports[0].get("name") == "metrics"
        and ports[0].get("port") == 9101
        and ports[0].get("targetPort") == "metrics"
        and ports[0].get("protocol") == "TCP",
        f"{environment}: aida-worker-metrics must expose only TCP 9101/metrics",
    )
    for document in documents:
        if document.value.get("kind") == "Ingress":
            spec_value = document.value.get("spec", {})
            for ingress_rule in spec_value.get("rules", []) or []:
                for path in (ingress_rule.get("http", {}) or {}).get("paths", []) or []:
                    backend = (path.get("backend", {}) or {}).get("service", {}) or {}
                    require(
                        backend.get("name") != "aida-worker-metrics",
                        f"{environment}: Ingress must not expose aida-worker-metrics",
                    )
                    require(
                        (backend.get("port", {}) or {}).get("number") != 9101,
                        f"{environment}: Ingress must not route to worker metrics port 9101",
                    )
        if document.value.get("kind") == "Service":
            service_value = document.value.get("spec", {})
            if service_value.get("type") in {"NodePort", "LoadBalancer", "ExternalName"}:
                require(
                    metadata(document).get("name") != "aida-worker-metrics",
                    f"{environment}: aida-worker-metrics must not be externally exposed",
                )


def validate_app_image(documents: Iterable[Document], environment: str) -> None:
    found = False
    for name, image in all_container_images(documents):
        if image.startswith(f"{APP_IMAGE}@"):
            found = True
            require(
                image.startswith(f"{APP_IMAGE}@sha256:"),
                f"{environment}: service image must use a digest",
            )
    require(found, f"{environment}: service image was not found")


def policy_spec(document: Document) -> dict[str, Any]:
    spec = document.value.get("spec")
    return spec if isinstance(spec, dict) else {}


def config_data(documents: Iterable[Document]) -> dict[str, Any]:
    for document in documents:
        if (
            document.value.get("kind") == "ConfigMap"
            and metadata(document).get("name") == "aida-service-config"
        ):
            data = document.value.get("data")
            return data if isinstance(data, dict) else {}
    raise ManifestError("aida-service-config ConfigMap was not found")


def validate_storage(documents: list[Document], environment: str) -> None:
    data = config_data(documents)
    require(
        data.get("SECURITY_SERVICE_ARTIFACT_BACKEND") == "s3",
        f"{environment}: artifact backend must be s3",
    )
    statefulsets = {
        metadata(d).get("name") for d in documents if d.value.get("kind") == "StatefulSet"
    }
    jobs = {metadata(d).get("name") for d in documents if d.value.get("kind") == "Job"}
    if environment == "production":
        require(
            "SECURITY_SERVICE_S3_ENDPOINT_URL" not in data,
            "production: S3 endpoint must use the managed provider default",
        )
        require(
            "aida-postgres" not in statefulsets,
            "production: in-cluster PostgreSQL is not allowed",
        )
        require(
            "aida-object-store" not in statefulsets,
            "production: in-cluster object storage is not allowed",
        )
    else:
        require(
            data.get("SECURITY_SERVICE_S3_ENDPOINT_URL") == "http://aida-object-store:9000",
            f"{environment}: artifacts must use the in-cluster object store",
        )
        require(
            "aida-postgres" in statefulsets,
            f"{environment}: in-cluster PostgreSQL is required",
        )
        require(
            "aida-object-store" in statefulsets,
            f"{environment}: in-cluster object store is required",
        )
        require(
            "aida-object-store-bucket" in jobs,
            f"{environment}: object store bucket initializer is required",
        )


def _mapped_external_secret_keys(document: Document, name: str) -> dict[str, Any]:
    require(
        annotations(document).get("argocd.argoproj.io/sync-wave") == "-2",
        f"production: {name} ExternalSecret must be applied before workloads (wave -2)",
    )
    spec = policy_spec(document)
    require(
        spec.get("secretStoreRef") == {"kind": "ClusterSecretStore", "name": "aida-secrets"},
        f"production: {name} ExternalSecret must use the managed ClusterSecretStore aida-secrets",
    )
    target = spec.get("target")
    require(
        isinstance(target, dict)
        and target.get("name") == name
        and target.get("creationPolicy") == "Owner"
        and target.get("deletionPolicy") == "Retain",
        f"production: {name} ExternalSecret must own {name} and retain it on deletion",
    )
    refresh = spec.get("refreshInterval")
    require(
        isinstance(refresh, str) and refresh not in {"", "0s"},
        f"production: {name} ExternalSecret must refresh credentials from the managed store",
    )
    data = spec.get("data")
    require(
        isinstance(data, list) and data,
        f"production: {name} ExternalSecret must map secret keys",
    )
    mapped: dict[str, Any] = {}
    for item in data:
        require(
            isinstance(item, dict)
            and isinstance(item.get("secretKey"), str)
            and bool(item["secretKey"])
            and isinstance(item.get("remoteRef"), dict)
            and isinstance(item["remoteRef"].get("key"), str)
            and bool(item["remoteRef"]["key"]),
            f"production: {name} ExternalSecret entries need secretKey and remoteRef.key",
        )
        assert isinstance(item, dict)
        secret_key = item["secretKey"]
        require(
            secret_key not in mapped,
            f"production: {name} ExternalSecret repeats secret key {secret_key}",
        )
        mapped[secret_key] = item["remoteRef"]["key"]
    return mapped


def validate_secrets(documents: list[Document], environment: str) -> None:
    plaintext = [d for d in documents if d.value.get("kind") == "Secret"]
    require(
        not plaintext,
        f"{environment}: plaintext Secret manifests are not allowed; use the secret bootstrap script or a managed store",
    )
    external_secrets = [d for d in documents if d.value.get("kind") == "ExternalSecret"]
    if environment != "production":
        require(
            not external_secrets,
            f"{environment}: ExternalSecret is wired only in production",
        )
        return
    require(
        len(external_secrets) == 2,
        "production: expected ExternalSecrets for aida-service-secrets and aida-policy-report-forwarder",
    )
    by_name = {metadata(document).get("name"): document for document in external_secrets}
    require(
        set(by_name) == {"aida-service-secrets", FORWARDER_SECRET},
        "production: ExternalSecrets must be named aida-service-secrets and "
        "aida-policy-report-forwarder",
    )

    service_secret = by_name["aida-service-secrets"]
    mapped_service = _mapped_external_secret_keys(service_secret, "aida-service-secrets")
    for key in SERVICE_SECRET_KEYS:
        remote_key = mapped_service.get(key)
        require(
            isinstance(remote_key, str) and bool(remote_key),
            f"production: ExternalSecret must map {key} from the managed store",
        )

    forwarder_secret = by_name[FORWARDER_SECRET]
    mapped_forwarder = _mapped_external_secret_keys(forwarder_secret, FORWARDER_SECRET)
    require(
        set(mapped_forwarder) == set(FORWARDER_SECRET_KEYS),
        "production: forwarder ExternalSecret must map only AIDA_API_URL, "
        "AIDA_TENANT, and AIDA_API_TOKEN",
    )
    for key in FORWARDER_SECRET_KEYS:
        remote_key = mapped_forwarder.get(key)
        require(
            isinstance(remote_key, str) and bool(remote_key),
            f"production: forwarder ExternalSecret must map {key} from the managed store",
        )
    require(
        len(set(mapped_forwarder.values())) == len(mapped_forwarder),
        "production: forwarder ExternalSecret must use distinct remote keys",
    )


def validate_backups(documents: list[Document], environment: str) -> None:
    cronjobs = {metadata(d).get("name"): d for d in documents if d.value.get("kind") == "CronJob"}
    pvcs = {
        metadata(d).get("name"): d
        for d in documents
        if d.value.get("kind") == "PersistentVolumeClaim"
    }
    if environment == "production":
        require(
            "aida-postgres-backup" not in cronjobs,
            "production: in-cluster PostgreSQL backups are not allowed; use managed provider backups",
        )
        require(
            "aida-postgres-backups" not in pvcs,
            "production: in-cluster PostgreSQL backup storage is not allowed",
        )
        return

    backup = cronjobs.get("aida-postgres-backup")
    require(backup is not None, f"{environment}: PostgreSQL backup CronJob is required")
    assert backup is not None
    require(
        annotations(backup).get("argocd.argoproj.io/sync-wave") == "-2",
        f"{environment}: PostgreSQL backup CronJob must be applied in wave -2",
    )
    spec = policy_spec(backup)
    require(
        isinstance(spec.get("schedule"), str) and bool(spec["schedule"]),
        f"{environment}: PostgreSQL backup needs a schedule",
    )
    require(
        spec.get("concurrencyPolicy") == "Forbid",
        f"{environment}: PostgreSQL backups must not overlap",
    )
    job_template = spec.get("jobTemplate")
    require(isinstance(job_template, dict), f"{environment}: PostgreSQL backup needs a jobTemplate")
    job_spec = job_template.get("spec")
    require(isinstance(job_spec, dict), f"{environment}: PostgreSQL backup needs a Job spec")
    require(
        isinstance(job_spec.get("backoffLimit"), int) and job_spec["backoffLimit"] <= 3,
        f"{environment}: PostgreSQL backup retries must be bounded",
    )
    require(
        isinstance(job_spec.get("activeDeadlineSeconds"), int),
        f"{environment}: PostgreSQL backup needs an activeDeadlineSeconds bound",
    )
    template = job_spec.get("template")
    require(isinstance(template, dict), f"{environment}: backup template is required")
    template_metadata = template.get("metadata") if isinstance(template, dict) else None
    pod_labels = template_metadata.get("labels", {}) if isinstance(template_metadata, dict) else {}
    require(
        pod_labels.get("app.kubernetes.io/part-of") == "ai-devsecops",
        f"{environment}: backup pods must be selected by the application egress policy",
    )
    pod_spec = template.get("spec")
    require(isinstance(pod_spec, dict), f"{environment}: backup pod spec is required")
    require(
        pod_spec.get("restartPolicy") == "OnFailure",
        f"{environment}: PostgreSQL backup must restart on failure",
    )
    backup_containers = [
        container
        for container in pod_spec.get("containers", [])
        if isinstance(container, dict) and container.get("name") == "backup"
    ]
    require(
        len(backup_containers) == 1,
        f"{environment}: PostgreSQL backup container 'backup' is required",
    )
    container = backup_containers[0]
    command = "\n".join(
        part
        for part in [*(container.get("command") or []), *(container.get("args") or [])]
        if isinstance(part, str)
    )
    require(
        "pg_dump" in command and "pg_restore --list" in command,
        f"{environment}: PostgreSQL backup must dump and verify the archive",
    )
    require(
        "-mtime" in command and ("rm -f" in command or "-delete" in command),
        f"{environment}: PostgreSQL backup must prune expired archives",
    )
    env = {
        entry.get("name"): entry
        for entry in container.get("env", [])
        if isinstance(entry, dict) and isinstance(entry.get("name"), str)
    }
    password = env.get("PGPASSWORD", {})
    require(
        "value" not in password
        and password.get("valueFrom", {}).get("secretKeyRef", {}).get("name")
        == "aida-postgres-secrets",
        f"{environment}: PostgreSQL backup must read the password from aida-postgres-secrets",
    )
    retention = env.get("BACKUP_RETENTION_DAYS", {}).get("value")
    require(
        isinstance(retention, str) and retention.isdigit() and 1 <= int(retention) <= 30,
        f"{environment}: PostgreSQL backup retention must be 1-30 days",
    )
    volumes = {
        volume.get("name"): volume
        for volume in pod_spec.get("volumes", [])
        if isinstance(volume, dict)
    }
    require(
        any(
            isinstance(volume, dict)
            and volume.get("persistentVolumeClaim", {}).get("claimName") == "aida-postgres-backups"
            for volume in volumes.values()
        ),
        f"{environment}: PostgreSQL backup must write to aida-postgres-backups",
    )

    pvc = pvcs.get("aida-postgres-backups")
    require(pvc is not None, f"{environment}: aida-postgres-backups PVC is required")
    assert pvc is not None
    require(
        annotations(pvc).get("argocd.argoproj.io/sync-wave") == "-2",
        f"{environment}: backup PVC must be applied in wave -2",
    )
    pvc_spec = policy_spec(pvc)
    require(
        pvc_spec.get("accessModes") == ["ReadWriteOnce"],
        f"{environment}: backup PVC must use ReadWriteOnce",
    )
    storage = pvc_spec.get("resources", {}).get("requests", {}).get("storage")
    require(
        isinstance(storage, str)
        and storage.endswith("Gi")
        and storage[:-2].isdigit()
        and int(storage[:-2]) >= 1,
        f"{environment}: backup PVC must request at least 1Gi",
    )


def _exact_match_labels(selector: Any, expected: dict[str, str]) -> bool:
    return (
        isinstance(selector, dict)
        and selector.get("matchLabels") == expected
        and "matchExpressions" not in selector
    )


def _selector_selects_labels(selector: Any, labels: dict[str, Any]) -> bool:
    if not isinstance(selector, dict):
        return False
    if selector.get("matchExpressions"):
        return True
    match_labels = selector.get("matchLabels", {})
    if not isinstance(match_labels, dict):
        return True
    return all(labels.get(key) == value for key, value in match_labels.items())


def _normalized_ports(rule: dict[str, Any], prefix: str) -> set[tuple[str, int]]:
    ports = rule.get("ports")
    require(
        isinstance(ports, list) and bool(ports),
        f"{prefix}: egress rules must specify explicit ports",
    )
    normalized: set[tuple[str, int]] = set()
    for entry in ports:
        require(
            isinstance(entry, dict)
            and set(entry) == {"protocol", "port"}
            and entry.get("protocol") in {"TCP", "UDP"}
            and isinstance(entry.get("port"), int)
            and not isinstance(entry.get("port"), bool)
            and 1 <= entry["port"] <= 65535,
            f"{prefix}: egress rule has an invalid port entry",
        )
        normalized.add((entry["protocol"], entry["port"]))
    return normalized


def _forwarder_egress_rule_kind(peers: Any, prefix: str) -> str:
    require(
        isinstance(peers, list) and bool(peers),
        f"{prefix}: egress rules must specify explicit destinations",
    )
    if (
        len(peers) == 1
        and isinstance(peers[0], dict)
        and set(peers[0]) == {"namespaceSelector", "podSelector"}
        and _exact_match_labels(
            peers[0].get("namespaceSelector"),
            {"kubernetes.io/metadata.name": "kube-system"},
        )
        and _exact_match_labels(peers[0].get("podSelector"), {"k8s-app": "kube-dns"})
    ):
        return "DNS"
    if (
        len(peers) == 1
        and isinstance(peers[0], dict)
        and set(peers[0]) == {"podSelector"}
        and _exact_match_labels(peers[0].get("podSelector"), {"app.kubernetes.io/name": "aida-api"})
    ):
        return "API service"
    if all(isinstance(peer, dict) and set(peer) == {"ipBlock"} for peer in peers):
        return "Kubernetes API"
    raise ManifestError(
        f"{prefix}: egress rule is not an allowed DNS, API service, or Kubernetes API destination"
    )


def _validate_kube_api_peers(peers: list[Any], prefix: str) -> None:
    for peer in peers:
        block = peer.get("ipBlock")
        require(
            isinstance(block, dict) and set(block) == {"cidr"},
            f"{prefix}: Kubernetes API egress must use cidr-only ipBlock peers without exceptions",
        )
        cidr = block.get("cidr")
        require(
            isinstance(cidr, str) and bool(cidr),
            f"{prefix}: Kubernetes API egress needs a CIDR",
        )
        try:
            network = ipaddress.ip_network(cidr, strict=True)
        except ValueError:
            raise ManifestError(f"{prefix}: invalid Kubernetes API egress CIDR {cidr}") from None
        require(
            network.prefixlen == network.max_prefixlen,
            f"{prefix}: Kubernetes API egress CIDR must be a single host route, not {cidr}",
        )
        require(
            not (network.version == LINK_LOCAL_CIDR.version and network.overlaps(LINK_LOCAL_CIDR)),
            f"{prefix}: Kubernetes API egress must not allow the metadata address range",
        )
        require(
            any(
                network.version == private.version and network.subnet_of(private)
                for private in PRIVATE_CIDRS
            ),
            f"{prefix}: Kubernetes API egress CIDR must be a single private host route",
        )


def validate_policy_report_forwarder(documents: list[Document], environment: str) -> None:
    prefix = f"{environment}: policy report forwarder"

    service_account = one_named(
        documents,
        "ServiceAccount",
        FORWARDER_NAME,
        f"{prefix}: expected one ServiceAccount {FORWARDER_NAME}",
    )
    require(
        service_account.value.get("automountServiceAccountToken") is False,
        f"{prefix}: ServiceAccount must disable token automount",
    )
    require(
        annotations(service_account).get("argocd.argoproj.io/sync-wave") == "-2",
        f"{prefix}: ServiceAccount must be applied before the CronJob (wave -2)",
    )

    role = one_named(
        documents,
        "Role",
        FORWARDER_NAME,
        f"{prefix}: expected one Role {FORWARDER_NAME}",
    )
    require(
        annotations(role).get("argocd.argoproj.io/sync-wave") == "-2",
        f"{prefix}: Role must be applied before the CronJob (wave -2)",
    )
    rules = role.value.get("rules")
    require(
        isinstance(rules, list) and len(rules) == 1 and isinstance(rules[0], dict),
        f"{prefix}: Role must declare exactly one rule",
    )
    rule = rules[0]
    require(
        set(rule) == {"apiGroups", "resources", "verbs"}
        and rule.get("apiGroups") == ["wgpolicyk8s.io"]
        and rule.get("resources") == ["policyreports"]
        and isinstance(rule.get("verbs"), list)
        and len(rule["verbs"]) == 2
        and set(rule["verbs"]) == {"get", "list"},
        f"{prefix}: Role must grant only get/list on wgpolicyk8s.io policyreports",
    )

    binding = one_named(
        documents,
        "RoleBinding",
        FORWARDER_NAME,
        f"{prefix}: expected one RoleBinding {FORWARDER_NAME}",
    )
    require(
        annotations(binding).get("argocd.argoproj.io/sync-wave") == "-2",
        f"{prefix}: RoleBinding must be applied before the CronJob (wave -2)",
    )
    require(
        binding.value.get("roleRef")
        == {
            "apiGroup": "rbac.authorization.k8s.io",
            "kind": "Role",
            "name": FORWARDER_NAME,
        },
        f"{prefix}: RoleBinding must reference the namespaced forwarder Role",
    )
    subjects = binding.value.get("subjects")
    require(
        isinstance(subjects, list) and len(subjects) == 1 and isinstance(subjects[0], dict),
        f"{prefix}: RoleBinding must bind exactly one ServiceAccount",
    )
    subject = subjects[0]
    require(
        set(subject) <= {"kind", "name", "namespace"}
        and subject.get("kind") == "ServiceAccount"
        and subject.get("name") == FORWARDER_NAME,
        f"{prefix}: RoleBinding must bind ServiceAccount {FORWARDER_NAME}",
    )
    binding_namespace = metadata(binding).get("namespace")
    if binding_namespace is not None:
        require(
            subject.get("namespace") in {None, binding_namespace},
            f"{prefix}: RoleBinding subject must stay in {binding_namespace}",
        )

    for document in documents:
        kind = document.value.get("kind")
        name = metadata(document).get("name", "<unnamed>")
        if kind == "ClusterRole":
            require(name != FORWARDER_NAME, f"{prefix}: ClusterRole is not allowed")
        if kind in {"ClusterRoleBinding", "RoleBinding"}:
            subjects_value = document.value.get("subjects")
            references_forwarder = False
            if isinstance(subjects_value, list):
                for candidate in subjects_value:
                    if (
                        isinstance(candidate, dict)
                        and candidate.get("kind") == "ServiceAccount"
                        and candidate.get("name") == FORWARDER_NAME
                    ):
                        references_forwarder = True
            if kind == "ClusterRoleBinding":
                require(
                    not references_forwarder,
                    f"{prefix}: cluster-scoped RoleBinding for the ServiceAccount is not allowed",
                )
            elif name != FORWARDER_NAME:
                require(
                    not references_forwarder,
                    f"{prefix}: only the forwarder RoleBinding may bind the ServiceAccount",
                )

    cronjob = one_named(
        documents,
        "CronJob",
        FORWARDER_NAME,
        f"{prefix}: expected one CronJob {FORWARDER_NAME}",
    )
    require(
        annotations(cronjob).get("argocd.argoproj.io/sync-wave") == "0",
        f"{prefix}: CronJob must be applied in sync wave 0",
    )
    spec = policy_spec(cronjob)
    schedule = spec.get("schedule")
    require(
        isinstance(schedule, str) and len(schedule.split()) == 5,
        f"{prefix}: CronJob schedule must be a five-field cron expression",
    )
    require(
        spec.get("concurrencyPolicy") == "Forbid",
        f"{prefix}: CronJob must use concurrencyPolicy Forbid",
    )
    starting_deadline = spec.get("startingDeadlineSeconds")
    require(
        isinstance(starting_deadline, int)
        and not isinstance(starting_deadline, bool)
        and 1 <= starting_deadline <= 600,
        f"{prefix}: CronJob startingDeadlineSeconds must be between 1 and 600",
    )
    for field in ("successfulJobsHistoryLimit", "failedJobsHistoryLimit"):
        history_limit = spec.get(field)
        require(
            isinstance(history_limit, int)
            and not isinstance(history_limit, bool)
            and 1 <= history_limit <= 5,
            f"{prefix}: CronJob {field} must be between 1 and 5",
        )

    job_template = spec.get("jobTemplate")
    require(isinstance(job_template, dict), f"{prefix}: CronJob needs a jobTemplate")
    job_spec = job_template.get("spec")
    require(isinstance(job_spec, dict), f"{prefix}: CronJob needs a Job spec")
    backoff_limit = job_spec.get("backoffLimit")
    require(
        isinstance(backoff_limit, int)
        and not isinstance(backoff_limit, bool)
        and 0 <= backoff_limit <= 3,
        f"{prefix}: CronJob backoffLimit must be bounded to 0-3",
    )
    active_deadline = job_spec.get("activeDeadlineSeconds")
    require(
        isinstance(active_deadline, int)
        and not isinstance(active_deadline, bool)
        and 30 <= active_deadline <= 900,
        f"{prefix}: CronJob activeDeadlineSeconds must be between 30 and 900",
    )

    template = job_spec.get("template")
    require(isinstance(template, dict), f"{prefix}: CronJob template is required")
    pod_metadata = template.get("metadata")
    require(isinstance(pod_metadata, dict), f"{prefix}: CronJob pod metadata is required")
    pod_labels = pod_metadata.get("labels")
    require(isinstance(pod_labels, dict), f"{prefix}: CronJob pod labels are required")
    for key in (
        "app.kubernetes.io/name",
        "app.kubernetes.io/part-of",
        "security.aida.io/owner",
        "security.aida.io/data-classification",
    ):
        require(
            isinstance(pod_labels.get(key), str) and bool(pod_labels[key]),
            f"{prefix}: pod labels must set {key}",
        )
    require(
        pod_labels.get("app.kubernetes.io/name") == FORWARDER_NAME,
        f"{prefix}: pod labels must use app.kubernetes.io/name {FORWARDER_NAME}",
    )
    require(
        pod_labels.get("app.kubernetes.io/part-of") != "ai-devsecops",
        f"{prefix}: pod labels must not be selected by aida-app-egress; "
        "use a distinct app.kubernetes.io/part-of value",
    )
    for policy in documents:
        if policy.value.get("kind") != "NetworkPolicy":
            continue
        policy_name = metadata(policy).get("name", "<unnamed>")
        if policy_name == FORWARDER_NETWORK_POLICY:
            continue
        policy_spec_value = policy_spec(policy)
        if (
            policy_spec_value.get("podSelector") == {}
            and not policy_spec_value.get("ingress")
            and not policy_spec_value.get("egress")
        ):
            continue
        require(
            not _selector_selects_labels(policy_spec_value.get("podSelector", {}), pod_labels),
            f"{prefix}: pod labels must not be selected by another NetworkPolicy ({policy_name})",
        )

    pod_spec = template.get("spec")
    require(isinstance(pod_spec, dict), f"{prefix}: CronJob pod spec is required")
    require(
        pod_spec.get("serviceAccountName") == FORWARDER_NAME,
        f"{prefix}: CronJob must use ServiceAccount {FORWARDER_NAME}",
    )
    require(
        pod_spec.get("automountServiceAccountToken") is False,
        f"{prefix}: CronJob pod must disable token automount",
    )
    require(
        pod_spec.get("restartPolicy") == "Never",
        f"{prefix}: CronJob pods must use restartPolicy Never",
    )
    require(not pod_spec.get("initContainers"), f"{prefix}: init containers are not allowed")
    pod_containers = pod_spec.get("containers")
    require(
        isinstance(pod_containers, list)
        and len(pod_containers) == 1
        and isinstance(pod_containers[0], dict),
        f"{prefix}: CronJob must run exactly one forwarder container",
    )
    container = pod_containers[0]
    image = container.get("image")
    require(
        isinstance(image, str)
        and bool(DIGEST_IMAGE.match(image))
        and image.startswith(f"{APP_IMAGE}@sha256:"),
        f"{prefix}: forwarder image must be the digest-pinned service image",
    )
    command = container.get("command")
    require(
        isinstance(command, list)
        and len(command) == 2
        and isinstance(command[0], str)
        and bool(FORWARDER_PYTHON.match(command[0]))
        and command[1] == FORWARDER_SCRIPT,
        f"{prefix}: container must invoke {FORWARDER_SCRIPT} directly with Python (no shell)",
    )
    args = container.get("args")
    require(
        isinstance(args, list)
        and len(args) == 2
        and all(isinstance(arg, str) for arg in args)
        and set(args) == {"--from-cluster", "--strict"},
        f"{prefix}: container must only receive --from-cluster and --strict",
    )
    require(
        container.get("envFrom") == [{"secretRef": {"name": FORWARDER_SECRET}}],
        f"{prefix}: envFrom must reference only Secret {FORWARDER_SECRET}",
    )
    env = container.get("env")
    require(
        isinstance(env, list)
        and len(env) == 1
        and isinstance(env[0], dict)
        and set(env[0]) == {"name", "valueFrom"}
        and env[0].get("name") == "AIDA_NAMESPACE"
        and env[0].get("valueFrom")
        == {"fieldRef": {"apiVersion": "v1", "fieldPath": "metadata.namespace"}},
        f"{prefix}: env must define only AIDA_NAMESPACE from metadata.namespace; "
        "credentials must come from the Secret",
    )

    volume_mounts = container.get("volumeMounts")
    require(isinstance(volume_mounts, list), f"{prefix}: container volumeMounts are required")
    sa_mounts = [
        mount
        for mount in volume_mounts
        if isinstance(mount, dict)
        and mount.get("mountPath") == "/var/run/secrets/kubernetes.io/serviceaccount"
    ]
    require(
        len(sa_mounts) == 1
        and sa_mounts[0].get("readOnly") is True
        and isinstance(sa_mounts[0].get("name"), str)
        and bool(sa_mounts[0]["name"]),
        f"{prefix}: ServiceAccount token volume must be mounted read-only",
    )
    sa_volume_name = sa_mounts[0]["name"]
    volumes = pod_spec.get("volumes")
    require(isinstance(volumes, list), f"{prefix}: pod volumes are required")
    volume_by_name: dict[str, dict[str, Any]] = {}
    for volume in volumes:
        require(isinstance(volume, dict), f"{prefix}: pod volumes must be objects")
        require(
            set(volume) <= {"name", "projected", "emptyDir"},
            f"{prefix}: pod volumes must be projected ServiceAccount data or bounded emptyDir",
        )
        volume_name = volume.get("name")
        require(
            isinstance(volume_name, str) and bool(volume_name),
            f"{prefix}: pod volumes need a name",
        )
        require(
            volume_name not in volume_by_name,
            f"{prefix}: pod volume names must be unique",
        )
        if "emptyDir" in volume:
            empty_dir = volume["emptyDir"]
            require(
                isinstance(empty_dir, dict) and bool(empty_dir.get("sizeLimit")),
                f"{prefix}: emptyDir volumes must set sizeLimit",
            )
        volume_by_name[volume_name] = volume
    require(
        sa_volume_name in volume_by_name,
        f"{prefix}: mounted ServiceAccount volume {sa_volume_name} was not found",
    )
    projected = volume_by_name[sa_volume_name].get("projected")
    require(isinstance(projected, dict), f"{prefix}: ServiceAccount volume must be projected")
    sources = projected.get("sources")
    require(
        isinstance(sources, list) and len(sources) == 3,
        f"{prefix}: ServiceAccount volume must contain only token, CA, and namespace sources",
    )
    for source in sources:
        require(
            isinstance(source, dict)
            and len(source) == 1
            and next(iter(source)) in {"serviceAccountToken", "configMap", "downwardAPI"},
            f"{prefix}: ServiceAccount volume must contain only token, CA, and namespace sources",
        )
    token_sources = [
        source["serviceAccountToken"]
        for source in sources
        if isinstance(source, dict) and "serviceAccountToken" in source
    ]
    ca_sources = [
        source["configMap"]
        for source in sources
        if isinstance(source, dict) and "configMap" in source
    ]
    namespace_sources = [
        source["downwardAPI"]
        for source in sources
        if isinstance(source, dict) and "downwardAPI" in source
    ]
    require(
        len(token_sources) == 1
        and isinstance(token_sources[0], dict)
        and token_sources[0].get("path") == "token"
        and isinstance(token_sources[0].get("expirationSeconds"), int)
        and not isinstance(token_sources[0].get("expirationSeconds"), bool)
        and 60 <= token_sources[0]["expirationSeconds"] <= 86400,
        f"{prefix}: ServiceAccount token projection must be bounded",
    )
    require(
        len(ca_sources) == 1
        and isinstance(ca_sources[0], dict)
        and ca_sources[0].get("name") == "kube-root-ca.crt"
        and ca_sources[0].get("items") == [{"key": "ca.crt", "path": "ca.crt"}],
        f"{prefix}: ServiceAccount volume must project the cluster CA bundle",
    )
    require(
        len(namespace_sources) == 1
        and isinstance(namespace_sources[0], dict)
        and namespace_sources[0].get("items")
        == [
            {
                "fieldRef": {"apiVersion": "v1", "fieldPath": "metadata.namespace"},
                "path": "namespace",
            }
        ],
        f"{prefix}: ServiceAccount volume must project the pod namespace",
    )

    network_policy = one_named(
        documents,
        "NetworkPolicy",
        FORWARDER_NETWORK_POLICY,
        f"{prefix}: expected one NetworkPolicy {FORWARDER_NETWORK_POLICY}",
    )
    require(
        annotations(network_policy).get("argocd.argoproj.io/sync-wave") == "-2",
        f"{prefix}: NetworkPolicy must be applied before the CronJob (wave -2)",
    )
    policy = policy_spec(network_policy)
    require(
        policy.get("podSelector") == {"matchLabels": {"app.kubernetes.io/name": FORWARDER_NAME}},
        f"{prefix}: NetworkPolicy must select only the forwarder pods",
    )
    require(
        policy.get("policyTypes") == ["Egress"] and not policy.get("ingress"),
        f"{prefix}: NetworkPolicy must be egress-only",
    )
    egress = policy.get("egress")
    require(
        isinstance(egress, list) and len(egress) == 3,
        f"{prefix}: NetworkPolicy must declare exactly DNS, API service, and Kubernetes API egress",
    )
    counts = {"DNS": 0, "API service": 0, "Kubernetes API": 0}
    for rule_entry in egress:
        require(isinstance(rule_entry, dict), f"{prefix}: egress rules must be objects")
        peers = rule_entry.get("to")
        rule_kind = _forwarder_egress_rule_kind(peers, prefix)
        ports = _normalized_ports(rule_entry, f"{prefix} {rule_kind} egress")
        if rule_kind == "DNS":
            require(
                ports == {("UDP", 53), ("TCP", 53)},
                f"{prefix}: DNS egress must allow only UDP/TCP 53",
            )
        elif rule_kind == "API service":
            require(
                ports == {("TCP", 8080)},
                f"{prefix}: API service egress must allow only TCP 8080",
            )
        else:
            assert isinstance(peers, list)
            _validate_kube_api_peers(peers, prefix)
            require(
                ports == {("TCP", 443)},
                f"{prefix}: Kubernetes API egress must allow only TCP 443",
            )
        counts[rule_kind] += 1
    for rule_kind, count in counts.items():
        require(
            count == 1,
            f"{prefix}: NetworkPolicy needs exactly one {rule_kind} egress rule",
        )

    _validate_api_ingress_allows_forwarder(documents, prefix)


def _validate_api_ingress_allows_forwarder(documents: list[Document], prefix: str) -> None:
    policy = one_named(
        documents,
        "NetworkPolicy",
        API_INGRESS_NETWORK_POLICY,
        f"{prefix}: expected one NetworkPolicy {API_INGRESS_NETWORK_POLICY}",
    )
    spec = policy_spec(policy)
    require(
        _exact_match_labels(spec.get("podSelector"), {"app.kubernetes.io/name": "aida-api"}),
        f"{prefix}: {API_INGRESS_NETWORK_POLICY} must select aida-api pods",
    )
    require(
        "Ingress" in spec.get("policyTypes", []),
        f"{prefix}: {API_INGRESS_NETWORK_POLICY} must enforce ingress",
    )
    ingress = spec.get("ingress")
    require(
        isinstance(ingress, list) and bool(ingress),
        f"{prefix}: {API_INGRESS_NETWORK_POLICY} must declare ingress rules",
    )
    expected_peer = {"podSelector": {"matchLabels": {"app.kubernetes.io/name": FORWARDER_NAME}}}
    expected_ports = {"protocol": "TCP", "port": 8080}
    matches = 0
    for rule in ingress:
        if not isinstance(rule, dict) or rule.get("from") != [expected_peer]:
            continue
        require(
            set(rule) == {"from", "ports"} and rule.get("ports") == [expected_ports],
            f"{prefix}: {API_INGRESS_NETWORK_POLICY} must allow only TCP 8080 "
            "from forwarder pods in the same namespace",
        )
        matches += 1
    require(
        matches == 1,
        f"{prefix}: {API_INGRESS_NETWORK_POLICY} must allow exactly one ingress rule "
        "from forwarder pods in the same namespace on TCP 8080",
    )


def validate_ingress(documents: list[Document], environment: str) -> None:
    ingresses = [d for d in documents if d.value.get("kind") == "Ingress"]
    if environment == "dev":
        require(not ingresses, "dev: ingress is not expected")
        return
    require(len(ingresses) == 1, f"{environment}: expected one Ingress")
    ingress = ingresses[0]
    spec = policy_spec(ingress)
    require(
        spec.get("ingressClassName") == "nginx",
        f"{environment}: Ingress must use the nginx class",
    )
    annotations_map = annotations(ingress)
    require(
        annotations_map.get("nginx.ingress.kubernetes.io/force-ssl-redirect") == "true",
        f"{environment}: Ingress must force HTTPS redirects",
    )
    require(
        annotations_map.get("nginx.ingress.kubernetes.io/hsts") == "true",
        f"{environment}: Ingress must enable HSTS",
    )
    hsts_age = annotations_map.get("nginx.ingress.kubernetes.io/hsts-max-age")
    require(
        isinstance(hsts_age, str) and hsts_age.isdigit() and int(hsts_age) >= 31536000,
        f"{environment}: Ingress HSTS max-age must be at least one year",
    )
    body_size = annotations_map.get("nginx.ingress.kubernetes.io/proxy-body-size")
    match = re.fullmatch(r"(\d+)m", body_size) if isinstance(body_size, str) else None
    require(
        match is not None and 1 <= int(match.group(1)) <= 64,
        f"{environment}: Ingress proxy-body-size must be bounded (1m-64m)",
    )
    for timeout_key in (
        "nginx.ingress.kubernetes.io/proxy-read-timeout",
        "nginx.ingress.kubernetes.io/proxy-send-timeout",
    ):
        timeout = annotations_map.get(timeout_key)
        require(
            isinstance(timeout, str) and timeout.isdigit() and 1 <= int(timeout) <= 120,
            f"{environment}: Ingress {timeout_key} must be bounded",
        )
    tls = spec.get("tls")
    require(
        isinstance(tls, list) and len(tls) == 1 and isinstance(tls[0], dict),
        f"{environment}: Ingress must define one TLS block",
    )
    tls_block = tls[0]
    tls_hosts = tls_block.get("hosts")
    require(
        isinstance(tls_hosts, list) and len(tls_hosts) == 1 and isinstance(tls_hosts[0], str),
        f"{environment}: Ingress TLS must cover exactly one host",
    )
    host = tls_hosts[0]
    require(
        bool(host) and "*" not in host,
        f"{environment}: Ingress host must be a concrete DNS name",
    )
    expected_secret = f"aida-{'production' if environment == 'production' else environment}-tls"
    require(
        tls_block.get("secretName") == expected_secret,
        f"{environment}: Ingress TLS secret must be {expected_secret}",
    )
    rules = spec.get("rules")
    require(
        isinstance(rules, list) and len(rules) == 1 and isinstance(rules[0], dict),
        f"{environment}: Ingress must define one rule",
    )
    rule = rules[0]
    require(
        rule.get("host") == host,
        f"{environment}: Ingress rule host must match the TLS host",
    )
    require(
        rule.get("http", {}).get("paths")
        == [
            {
                "path": "/",
                "pathType": "Prefix",
                "backend": {"service": {"name": "aida-api", "port": {"number": 80}}},
            }
        ],
        f"{environment}: Ingress must route only / to aida-api:80",
    )


def validate_network_egress(documents: list[Document], environment: str) -> None:
    policies = [d for d in documents if d.value.get("kind") == "NetworkPolicy"]
    saw_public_rule = False
    for policy in policies:
        name = metadata(policy).get("name", "<unnamed>")
        spec = policy_spec(policy)
        if "Egress" not in spec.get("policyTypes", []):
            continue
        for rule in spec.get("egress", []) or []:
            if not isinstance(rule, dict):
                continue
            ports = {
                entry.get("port")
                for entry in rule.get("ports", []) or []
                if isinstance(entry, dict)
            }
            for peer in rule.get("to", []) or []:
                if not isinstance(peer, dict):
                    continue
                block = peer.get("ipBlock")
                if not isinstance(block, dict):
                    continue
                cidr = block.get("cidr")
                if not isinstance(cidr, str):
                    continue
                network = ipaddress.ip_network(cidr, strict=False)
                excepts = {
                    ipaddress.ip_network(value, strict=False)
                    for value in block.get("except", []) or []
                    if isinstance(value, str)
                }
                if network == ipaddress.ip_network("0.0.0.0/0"):
                    saw_public_rule = True
                    require(
                        any(item.overlaps(LINK_LOCAL_CIDR) for item in excepts),
                        f"{environment}: {name} public egress must exclude the metadata address range",
                    )
                    for private in PRIVATE_CIDRS:
                        require(
                            any(item.overlaps(private) for item in excepts),
                            f"{environment}: {name} public egress must exclude private ranges",
                        )
                    require(
                        5432 not in ports,
                        f"{environment}: {name} must not expose PostgreSQL to public egress",
                    )
                    continue
                require(
                    not network.overlaps(LINK_LOCAL_CIDR),
                    f"{environment}: {name} must not allow the metadata address range",
                )
                if any(network.overlaps(private) for private in PRIVATE_CIDRS):
                    require(
                        bool(ports) and ports <= {5432, 443},
                        f"{environment}: {name} private egress must be limited to PostgreSQL 5432 and HTTPS 443",
                    )
    require(
        saw_public_rule,
        f"{environment}: public HTTPS/SSH egress NetworkPolicy rule is required",
    )


def validate_sync_order(documents: list[Document], environment: str) -> None:
    namespace_suffix = "prod" if environment == "production" else environment
    by_kind_name = {
        (document.value.get("kind"), metadata(document).get("name")): document
        for document in documents
    }

    namespace = by_kind_name.get(("Namespace", f"ai-devsecops-{namespace_suffix}"))
    require(namespace is not None, f"{environment}: Namespace was not found")
    require(
        annotations(namespace).get("argocd.argoproj.io/sync-wave") == "-3",
        f"{environment}: Namespace must be applied in sync wave -3",
    )

    if environment != "production":
        for store in ("aida-postgres", "aida-object-store"):
            for kind in ("StatefulSet", "Service"):
                document = by_kind_name.get((kind, store))
                require(document is not None, f"{environment}: {kind} {store} was not found")
                require(
                    annotations(document).get("argocd.argoproj.io/sync-wave") == "-2",
                    f"{environment}: {kind} {store} must be ready before the migration (wave -2)",
                )
        bucket = by_kind_name.get(("Job", "aida-object-store-bucket"))
        require(bucket is not None, f"{environment}: bucket initializer was not found")
        require(
            annotations(bucket).get("argocd.argoproj.io/hook") == "PostSync",
            f"{environment}: bucket initializer must remain a PostSync hook",
        )

    service_account = by_kind_name.get(("ServiceAccount", "aida-service"))
    require(service_account is not None, f"{environment}: aida-service account was not found")
    require(
        annotations(service_account).get("argocd.argoproj.io/sync-wave") == "-2",
        f"{environment}: service account must exist before the migration (wave -2)",
    )

    network_policies = [d for d in documents if d.value.get("kind") == "NetworkPolicy"]
    require(network_policies, f"{environment}: network policies were not found")
    for policy in network_policies:
        name = metadata(policy).get("name", "<unnamed>")
        require(
            annotations(policy).get("argocd.argoproj.io/sync-wave") == "-2",
            f"{environment}: network policy {name} must be applied in wave -2",
        )

    migrate = by_kind_name.get(("Job", "aida-migrate"))
    require(migrate is not None, f"{environment}: migration Job was not found")
    migrate_annotations = annotations(migrate)
    require(
        migrate_annotations.get("argocd.argoproj.io/sync-wave") == "-1",
        f"{environment}: migration Job must run in sync wave -1",
    )
    sync_options = {
        item.strip()
        for item in migrate_annotations.get("argocd.argoproj.io/sync-options", "").split(",")
    }
    require(
        {"Force=true", "Replace=true"} <= sync_options,
        f"{environment}: migration Job must use Force=true,Replace=true",
    )
    require(
        "argocd.argoproj.io/hook" not in migrate_annotations,
        f"{environment}: migration Job must be a sync resource, not a hook",
    )
    require(
        migrate.value.get("spec", {}).get("ttlSecondsAfterFinished") is None,
        f"{environment}: migration Job must not expire before the next release",
    )


def validate_kyverno(documents: list[Document], mode: str) -> None:
    policies = [d for d in documents if d.value.get("kind") in POLICY_KINDS]
    require(len(policies) == 4, f"{mode}: expected four Kyverno policies")
    expected_action = "Audit" if mode == "audit" else "Deny"
    suffix = f"-{mode}"
    for policy in policies:
        name = metadata(policy).get("name", "<unnamed>")
        require(name.endswith(suffix), f"{mode}: policy {name} must end with {suffix}")
        require(
            policy.value.get("apiVersion") == "policies.kyverno.io/v1",
            f"{mode}: {name} must use policies.kyverno.io/v1",
        )
        spec = policy_spec(policy)
        require(
            spec.get("validationActions") == [expected_action],
            f"{mode}: {name} must use validationActions [{expected_action}]",
        )
        match_constraints = spec.get("matchConstraints")
        require(
            isinstance(match_constraints, dict),
            f"{mode}: {name} must declare matchConstraints",
        )
        # Policies are scoped by namespace in matchConditions. A label selector
        # would let a workload bypass every policy by dropping the label.
        require(
            "objectSelector" not in match_constraints,
            f"{mode}: {name} must not use an objectSelector label bypass",
        )
        require(
            "namespaceSelector" not in match_constraints,
            f"{mode}: {name} must scope namespaces in matchConditions",
        )
        expected_failure_policy = "Ignore" if mode == "audit" else "Fail"
        require(
            spec.get("failurePolicy") == expected_failure_policy,
            f"{mode}: {name} must use failurePolicy {expected_failure_policy}",
        )
        timeout = spec.get("webhookConfiguration", {}).get("timeoutSeconds")
        require(
            isinstance(timeout, int) and 1 <= timeout <= 30,
            f"{mode}: {name} webhook timeout must be between 1 and 30 seconds",
        )
        conditions = spec.get("matchConditions")
        require(
            isinstance(conditions, list) and len(conditions) == 1,
            f"{mode}: {name} must declare one match condition",
        )
        expression = conditions[0].get("expression", "")
        require(
            isinstance(expression, str) and "ai-devsecops-" in expression,
            f"{mode}: {name} must scope its namespace match",
        )
        require(
            "app.kubernetes.io/part-of" not in expression,
            f"{mode}: {name} must not scope enforcement with workload labels",
        )
        if mode == "audit":
            require(
                "ai-devsecops-dev" in expression
                and "ai-devsecops-staging" in expression
                and "ai-devsecops-prod" not in expression,
                f"{mode}: {name} must target only dev and staging",
            )
        else:
            require(
                "ai-devsecops-prod" in expression
                and "ai-devsecops-dev" not in expression
                and "ai-devsecops-staging" not in expression,
                f"{mode}: {name} must target only production",
            )

    image_policies = [d for d in policies if d.value.get("kind") == "ImageValidatingPolicy"]
    require(len(image_policies) == 1, f"{mode}: expected one ImageValidatingPolicy")
    spec = policy_spec(image_policies[0])
    attestations = {
        item.get("intoto", {}).get("type")
        for item in spec.get("attestations", [])
        if isinstance(item, dict)
    }
    require(
        "https://cyclonedx.org/bom" in attestations,
        f"{mode}: CycloneDX SBOM attestation is required",
    )
    require(
        "https://slsa.dev/provenance/v0.2" in attestations,
        f"{mode}: SLSA provenance attestation is required",
    )
    require(
        "https://ai-devsecops.dev/attestations/security-receipt/v1" in attestations,
        f"{mode}: signed image security-receipt attestation is required",
    )
    configurations = spec.get("validationConfigurations", {})
    require(
        configurations.get("verifyDigest") is True and configurations.get("mutateDigest") is False,
        f"{mode}: image policies must verify digests without mutating them",
    )
    identities = (
        spec.get("attestors", [{}])[0].get("cosign", {}).get("keyless", {}).get("identities", [])
    )
    require(
        identities
        == [
            {
                "subject": "https://github.com/jesser0103/AI-DevSecOps/"
                ".github/workflows/ci.yml@refs/heads/main",
                "issuer": "https://token.actions.githubusercontent.com",
            }
        ],
        f"{mode}: keyless identity must be the main release workflow",
    )
    validation_source = " ".join(
        " ".join(str(item.get("expression", "")).split())
        for item in spec.get("validations", [])
        if isinstance(item, dict)
    )
    for fragment, description in (
        ("attestations.securityReceipt", "security receipt signature verification"),
        ("predicate.schema_version", "security receipt schema check"),
        ("predicate.decision == 'APPROVE'", "security receipt APPROVE decision check"),
        ("predicate.image.reference == image", "security receipt digest binding"),
        ("predicate.builder.workflow_ref", "security receipt workflow binding"),
        ("predicate.evidence.sbom_format", "security receipt CycloneDX evidence check"),
    ):
        require(
            fragment in validation_source,
            f"{mode}: image policy must include the {description}",
        )


def validate_argocd(documents: list[Document]) -> None:
    applications = [d for d in documents if d.value.get("kind") == "Application"]
    projects = [d for d in documents if d.value.get("kind") == "AppProject"]
    require(len(projects) == 1, "argocd: expected one AppProject")
    require(len(applications) == 5, "argocd: expected five Applications")

    by_name = {metadata(app).get("name"): app for app in applications}
    for name in (
        "aida-dev",
        "aida-staging",
        "aida-production",
        "aida-policies-audit",
        "aida-policies-enforce",
    ):
        require(name in by_name, f"argocd: missing Application {name}")

    for name in ("aida-dev", "aida-staging", "aida-policies-audit"):
        policy = by_name[name].value.get("spec", {}).get("syncPolicy", {})
        require(
            policy.get("automated", {}).get("prune") is True,
            f"argocd: {name} must auto-sync with pruning",
        )
    for name in ("aida-production", "aida-policies-enforce"):
        policy = by_name[name].value.get("spec", {}).get("syncPolicy", {})
        require(
            "automated" not in policy,
            f"argocd: {name} must require a manual sync",
        )


OBSERVABILITY_ALERTS: dict[str, tuple[str, str, str]] = {
    "AidaApiUnavailable": ("api", "critical", "api-unavailable"),
    "AidaApiMetricsRefreshErrors": ("api", "warning", "api-metrics-refresh-errors"),
    "AidaApiHigh5xxRatio": ("api", "critical", "api-high-5xx-ratio"),
    "AidaApiHighLatency": ("api", "warning", "api-high-latency"),
    "AidaWorkerUnavailable": ("worker", "critical", "worker-unavailable"),
    "AidaScanQueueDepthHigh": ("worker", "warning", "scan-queue-depth-high"),
    "AidaScanQueueGrowing": ("worker", "warning", "scan-queue-growing"),
    "AidaScanQueueOldestJobHigh": ("worker", "warning", "scan-queue-oldest-job-high"),
    "AidaStaleJobsRecovered": ("worker", "warning", "stale-jobs-recovered"),
    "AidaRepeatedScanFailures": ("worker", "warning", "repeated-scan-failures"),
    "AidaEvidenceVerificationFailures": ("evidence", "critical", "evidence-verification-failures"),
    "AidaArtifactDigestMismatches": ("evidence", "critical", "artifact-digest-mismatches"),
    "AidaKyvernoEnforcedPolicyFailure": (
        "kyverno",
        "critical",
        "kyverno-enforced-policy-failure",
    ),
    "AidaKyvernoUnexpectedAdmissionDenial": (
        "kyverno",
        "warning",
        "kyverno-unexpected-admission-denial",
    ),
    "AidaArgoAppOutOfSync": ("argocd", "warning", "argo-app-out-of-sync"),
    "AidaArgoSyncFailed": ("argocd", "critical", "argo-sync-failed"),
    "AidaArgoAppDegradedOrUnknown": ("argocd", "warning", "argo-app-degraded-or-unknown"),
    "AidaArgoProductionAutoSyncUnexpected": (
        "argocd",
        "critical",
        "argo-production-autosync-unexpected",
    ),
    "AidaPostgresBackupJobFailed": ("backups", "critical", "postgres-backup-job-failed"),
    "AidaPostgresBackupStale": ("backups", "critical", "postgres-backup-stale"),
    "AidaPostgresBackupPvcUsageHigh": ("backups", "warning", "postgres-backup-pvc-usage-high"),
    "AidaPolicyReportForwarderJobFailed": (
        "forwarder",
        "warning",
        "policy-report-forwarder-job-failed",
    ),
    "AidaPolicyReportForwarderStale": ("forwarder", "warning", "policy-report-forwarder-stale"),
    "AidaIngressTlsCertificateExpiring": ("ingress", "warning", "ingress-tls-certificate-expiring"),
}
OBSERVABILITY_RUNBOOK_URL = (
    "https://github.com/jesser0103/AI-DevSecOps/blob/main/docs/phase6-operations.md"
)
OBSERVABILITY_RUNBOOK_LABELS = (
    "**Symptom:**",
    "**Query:**",
    "**Likely causes:**",
    "**Safe mitigation:**",
    "**Rollback and escalation:**",
    "**Recovery verification:**",
)
OBSERVABILITY_SCRAPE_JOBS = frozenset(
    {
        "security-api",
        "security-worker",
        "kube-state-metrics",
        "kyverno",
        "argocd-application-controller",
        "ingress-nginx-controller",
    }
)
PROMETHEUS_DURATION = re.compile(r"^(?:[0-9]+(?:ms|s|m|h|d|w|y))+$")
SERVICE_DNS_TARGET = re.compile(
    r"^[a-z0-9-]+(?:\.[a-z0-9-]+)*\.svc\.cluster\.local(?::[0-9]{1,5})?$"
)
API_METRICS_TARGET = re.compile(
    r"^aida-api\.ai-devsecops-(?:dev|staging|prod)\.svc\.cluster\.local:80$"
)
WORKER_METRICS_TARGET = re.compile(
    r"^aida-worker-metrics\.ai-devsecops-(?:dev|staging|prod)\.svc\.cluster\.local:9101$"
)
OBSERVABILITY_SECRET_MARKERS = (
    "{{",
    "}}",
    "${{",
    "BEGIN PRIVATE KEY",
    "Authorization:",
    "Bearer ",
    "AIDA_API_TOKEN",
    "AIDA_API_URL",
    "SECURITY_SERVICE_JWT_SECRET",
    "SECURITY_SERVICE_DATABASE_URL",
)
INLINE_SCRAPE_SECRET_KEYS = frozenset(
    {
        "credentials",
        "bearer_token",
        "bearer_token_file",
        "password",
        "password_file",
        "basic_auth",
        "client_secret",
        "secret",
        "token",
    }
)


def _observability_text_is_safe(value: Any) -> bool:
    if isinstance(value, str):
        return not any(marker in value for marker in OBSERVABILITY_SECRET_MARKERS)
    return True


def _walk_scrape(value: Any, trail: str = "") -> Iterator[tuple[str, Any]]:
    if isinstance(value, dict):
        for key, item in value.items():
            key_text = str(key)
            yield f"{trail}.{key_text}" if trail else key_text, item
            yield from _walk_scrape(item, f"{trail}.{key_text}" if trail else key_text)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from _walk_scrape(item, f"{trail}[{index}]")


def _runbook_section(operations_text: str, slug: str) -> str:
    anchor = f'<a id="runbook-{slug}"></a>'
    require(
        operations_text.count(anchor) == 1, f"observability: expected one runbook anchor {anchor}"
    )
    start = operations_text.index(anchor)
    match = re.search(r'<a id="runbook-[a-z0-9-]+"></a>', operations_text[start + len(anchor) :])
    end = start + len(anchor) + match.start() if match else len(operations_text)
    return operations_text[start:end]


def validate_observability(
    rules_documents: list[Document],
    scrape_documents: list[Document],
    operations_text: str,
) -> None:
    require(len(rules_documents) == 1, "observability: expected one alert rule document")
    rules_document = rules_documents[0]
    require(
        metadata(rules_document).get("name") is None,
        "observability: alert rules must stay a plain Prometheus rule file, not a CRD",
    )
    groups = rules_document.value.get("groups")
    require(isinstance(groups, list) and bool(groups), "observability: rules need groups")
    seen_alerts: dict[str, Document] = {}
    for group_index, group in enumerate(groups):
        require(isinstance(group, dict), f"observability: group {group_index} must be a mapping")
        require(
            set(group) <= {"name", "interval", "rules"},
            f"observability: group {group_index} has unexpected keys",
        )
        require(
            isinstance(group.get("name"), str) and bool(group["name"].strip()),
            f"observability: group {group_index} needs a name",
        )
        if "interval" in group:
            require(
                isinstance(group["interval"], str)
                and PROMETHEUS_DURATION.fullmatch(group["interval"]) is not None,
                f"observability: group {group['name']} interval is invalid",
            )
        rules = group.get("rules")
        require(
            isinstance(rules, list) and bool(rules),
            f"observability: group {group['name']} needs rules",
        )
        for rule in rules:
            require(isinstance(rule, dict), "observability: alert rule must be a mapping")
            alert_name = rule.get("alert")
            require(
                isinstance(alert_name, str) and alert_name in OBSERVABILITY_ALERTS,
                f"observability: unexpected alert {alert_name!r}",
            )
            require(alert_name not in seen_alerts, f"observability: duplicate alert {alert_name}")
            seen_alerts[alert_name] = Document(rules_document.path, rule)
            require(
                set(rule) <= {"alert", "expr", "for", "labels", "annotations"},
                f"observability: {alert_name} has unexpected rule fields",
            )
            expr = rule.get("expr")
            require(
                isinstance(expr, str) and bool(expr.strip()),
                f"observability: {alert_name} needs an expression",
            )
            require(
                _observability_text_is_safe(expr),
                f"observability: {alert_name} expression contains templating or secret markers",
            )
            for marker in ("policyreport", "rawpolicyreport", "authorization", "credential"):
                require(
                    marker not in expr.lower(),
                    f"observability: {alert_name} expression references sensitive or raw-report data",
                )
            for_job = rule.get("for")
            require(
                isinstance(for_job, str) and PROMETHEUS_DURATION.fullmatch(for_job) is not None,
                f"observability: {alert_name} for duration is invalid",
            )
            labels = rule.get("labels")
            expected_component, expected_severity, expected_runbook = OBSERVABILITY_ALERTS[
                alert_name
            ]
            require(
                isinstance(labels, dict)
                and set(labels) == {"severity", "component", "runbook"}
                and labels.get("severity") == expected_severity
                and labels.get("component") == expected_component
                and labels.get("runbook") == expected_runbook,
                f"observability: {alert_name} labels do not match the alert catalogue",
            )
            rule_annotations = rule.get("annotations")
            require(
                isinstance(rule_annotations, dict)
                and set(rule_annotations) == {"summary", "description", "runbook_url"},
                f"observability: {alert_name} needs only summary, description, and runbook_url annotations",
            )
            for annotation_key, annotation_value in rule_annotations.items():
                require(
                    isinstance(annotation_value, str) and bool(annotation_value.strip()),
                    f"observability: {alert_name} annotation {annotation_key} must be text",
                )
                require(
                    _observability_text_is_safe(annotation_value),
                    f"observability: {alert_name} annotation {annotation_key} contains templating or secret markers",
                )
                require(
                    "{{" not in annotation_value and "$" not in annotation_value,
                    f"observability: {alert_name} annotation {annotation_key} must be static",
                )
            expected_url = f"{OBSERVABILITY_RUNBOOK_URL}#runbook-{expected_runbook}"
            require(
                rule_annotations["runbook_url"] == expected_url,
                f"observability: {alert_name} runbook_url must be {expected_url}",
            )
            section = _runbook_section(operations_text, expected_runbook)
            for runbook_label in OBSERVABILITY_RUNBOOK_LABELS:
                require(
                    runbook_label in section,
                    f"observability: runbook {expected_runbook} is missing {runbook_label}",
                )
    require(
        set(seen_alerts) == set(OBSERVABILITY_ALERTS),
        "observability: alert catalogue is incomplete: "
        + ", ".join(sorted(set(OBSERVABILITY_ALERTS) - set(seen_alerts))),
    )

    require(len(scrape_documents) == 1, "observability: expected one scrape example document")
    scrape_document = scrape_documents[0]
    scrape_configs = scrape_document.value.get("scrape_configs")
    require(
        isinstance(scrape_configs, list) and bool(scrape_configs),
        "observability: scrape example needs scrape_configs",
    )
    jobs: dict[str, dict[str, Any]] = {}
    for job in scrape_configs:
        require(isinstance(job, dict), "observability: scrape job must be a mapping")
        job_name = job.get("job_name")
        require(
            isinstance(job_name, str) and job_name in OBSERVABILITY_SCRAPE_JOBS,
            f"observability: unexpected scrape job {job_name!r}",
        )
        require(job_name not in jobs, f"observability: duplicate scrape job {job_name}")
        jobs[job_name] = job
        require(
            job.get("metrics_path") == "/metrics" and job.get("scheme") == "http",
            f"observability: scrape job {job_name} must use /metrics over cluster-internal HTTP",
        )
        static_configs = job.get("static_configs")
        require(
            isinstance(static_configs, list) and bool(static_configs),
            f"observability: scrape job {job_name} needs static_configs",
        )
        targets: list[str] = []
        for static in static_configs:
            require(
                isinstance(static, dict) and isinstance(static.get("targets"), list),
                f"observability: scrape job {job_name} needs target lists",
            )
            targets.extend(str(target) for target in static["targets"])
        require(bool(targets), f"observability: scrape job {job_name} needs targets")
        for target in targets:
            require(
                SERVICE_DNS_TARGET.fullmatch(target) is not None,
                f"observability: scrape job {job_name} target {target!r} must be cluster-internal Service DNS",
            )
    require(
        set(jobs) == OBSERVABILITY_SCRAPE_JOBS,
        "observability: scrape examples must cover API, worker, and prerequisite controllers",
    )
    api_job = jobs["security-api"]
    authorization = api_job.get("authorization")
    require(
        isinstance(authorization, dict)
        and authorization.get("type") == "Bearer"
        and authorization.get("credentials_file")
        == "/etc/prometheus/secrets/security-service-metrics-token"
        and "credentials" not in authorization,
        "observability: security-api must use mounted credentials_file bearer auth without inline credentials",
    )
    api_targets = [
        str(target) for static in api_job["static_configs"] for target in static["targets"]
    ]
    require(
        all(API_METRICS_TARGET.fullmatch(target) for target in api_targets),
        "observability: security-api target must be the in-cluster API Service on port 80",
    )
    worker_job = jobs["security-worker"]
    for forbidden in ("authorization", "basic_auth", "tls_config"):
        require(
            forbidden not in worker_job,
            f"observability: security-worker endpoint has no {forbidden}; keep privacy in the NetworkPolicy",
        )
    worker_targets = [
        str(target) for static in worker_job["static_configs"] for target in static["targets"]
    ]
    require(
        all(WORKER_METRICS_TARGET.fullmatch(target) for target in worker_targets),
        "observability: security-worker target must be the private worker metrics Service on port 9101",
    )
    for trail, item in _walk_scrape(scrape_document.value):
        key = trail.rsplit(".", 1)[-1]
        require(
            key not in INLINE_SCRAPE_SECRET_KEYS,
            f"observability: scrape example contains inline secret field {trail}",
        )
        if isinstance(item, str):
            lowered = item.lower()
            require(
                "bearer " not in lowered and "token=" not in lowered and "password=" not in lowered,
                f"observability: scrape example contains a literal credential at {trail}",
            )


def validate_observability_paths(observability_root: Path, operations_doc: Path) -> None:
    rules_path = observability_root / "rules" / "aida-alerts.yaml"
    scrape_path = observability_root / "scrape" / "prometheus.yml"
    for path in (rules_path, scrape_path, operations_doc):
        require(path.is_file(), f"observability: missing {path}")
    rules_documents = load_documents(rules_path.read_text(encoding="utf-8"), str(rules_path))
    scrape_documents = load_documents(scrape_path.read_text(encoding="utf-8"), str(scrape_path))
    validate_observability(
        rules_documents,
        scrape_documents,
        operations_doc.read_text(encoding="utf-8"),
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kustomize", default="kustomize")
    parser.add_argument("--kubernetes-root", type=Path, default=Path("deploy/kubernetes"))
    parser.add_argument("--kyverno-root", type=Path, default=Path("deploy/kyverno"))
    parser.add_argument("--argocd-root", type=Path, default=Path("deploy/argocd"))
    parser.add_argument("--observability-root", type=Path, default=Path("deploy/observability"))
    parser.add_argument(
        "--operations-doc",
        type=Path,
        default=Path("docs/phase6-operations.md"),
    )
    args = parser.parse_args()

    try:
        for environment in ("dev", "staging", "production"):
            overlay = args.kubernetes_root / "overlays" / environment
            documents = load_documents(run_kustomize(args.kustomize, overlay), str(overlay))
            validate_kubernetes(documents, environment)
            validate_worker_metrics_privacy(documents, environment)
            validate_app_image(documents, environment)
            validate_policy_report_forwarder(documents, environment)
            validate_storage(documents, environment)
            validate_secrets(documents, environment)
            validate_backups(documents, environment)
            validate_ingress(documents, environment)
            validate_network_egress(documents, environment)
            validate_sync_order(documents, environment)
            print(f"kubernetes/{environment}: ok")

        for mode in ("audit", "enforce"):
            overlay = args.kyverno_root / "overlays" / mode
            documents = load_documents(run_kustomize(args.kustomize, overlay), str(overlay))
            validate_kyverno(documents, mode)
            print(f"kyverno/{mode}: ok")

        documents = load_documents(
            run_kustomize(args.kustomize, args.argocd_root), str(args.argocd_root)
        )
        validate_argocd(documents)
        print("argocd: ok")

        validate_observability_paths(args.observability_root, args.operations_doc)
        print("observability: ok")
    except (ManifestError, yaml.YAMLError) as exc:
        print(f"manifest validation failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
