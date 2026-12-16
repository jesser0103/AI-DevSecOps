#!/usr/bin/env python3
"""Validate the Phase 5 Kubernetes, Kyverno, and Argo CD manifests.

The checks are intentionally structural. Schema validation is performed by
kubeconform in CI; this script enforces the project-specific security contract
that a generic schema cannot express.
"""

from __future__ import annotations

import argparse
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
WORKLOAD_KINDS = {"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job"}
POLICY_KINDS = {"ValidatingPolicy", "ImageValidatingPolicy"}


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


def annotations(document: Document) -> dict[str, Any]:
    value = metadata(document).get("annotations")
    return value if isinstance(value, dict) else {}


def workload_pod_spec(document: Document) -> dict[str, Any] | None:
    if document.value.get("kind") not in WORKLOAD_KINDS:
        return None
    template = document.value.get("spec", {}).get("template")
    if not isinstance(template, dict):
        return None
    spec = template.get("spec")
    return spec if isinstance(spec, dict) else None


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
        if environment != "dev" and document.value.get("kind") != "Job":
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


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kustomize", default="kustomize")
    parser.add_argument("--kubernetes-root", type=Path, default=Path("deploy/kubernetes"))
    parser.add_argument("--kyverno-root", type=Path, default=Path("deploy/kyverno"))
    parser.add_argument("--argocd-root", type=Path, default=Path("deploy/argocd"))
    args = parser.parse_args()

    try:
        for environment in ("dev", "staging", "production"):
            overlay = args.kubernetes_root / "overlays" / environment
            documents = load_documents(run_kustomize(args.kustomize, overlay), str(overlay))
            validate_kubernetes(documents, environment)
            validate_app_image(documents, environment)
            validate_storage(documents, environment)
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
    except (ManifestError, yaml.YAMLError) as exc:
        print(f"manifest validation failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
