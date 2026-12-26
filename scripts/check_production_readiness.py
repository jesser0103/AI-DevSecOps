#!/usr/bin/env python3
"""Fail-closed production readiness preflight for rendered Kubernetes manifests.

The preflight checks machine-verifiable prerequisites that cannot be proven by a
generic schema validator:

- production Ingress hosts and TLS secret names are concrete and not
  placeholders;
- production ``ExternalSecret`` resources reference the managed
  ``ClusterSecretStore`` and map non-placeholder secret keys;
- no in-cluster PostgreSQL, object-store, or backup resources are declared;
- NetworkPolicy egress uses narrowed private CIDRs, bounded public rules, and
  no metadata-range exposure.

The command is read-only. By default it renders
``deploy/kubernetes/overlays/production`` with Kustomize; pass rendered YAML or
JSON files (or ``-`` for stdin) to inspect an already-rendered manifest set. It
never mutates a cluster and never triggers Argo CD.

The repository's checked-in production placeholders intentionally fail the
preflight. Replace the placeholder host/TLS values and the broad private egress
CIDRs before using this command as a production sync gate. Manual operator
approval for RPO/RTO, provider backups, and restore drills remains required.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

try:
    from scripts.validate_manifests import (
        FORWARDER_SECRET,
        FORWARDER_SECRET_KEYS,
        SERVICE_SECRET_KEYS,
        Document,
        ManifestError,
        containers,
        load_documents,
        metadata,
        run_kustomize,
        workload_pod_spec,
    )
except ModuleNotFoundError:
    from validate_manifests import (  # type: ignore[no-redef]
        FORWARDER_SECRET,
        FORWARDER_SECRET_KEYS,
        SERVICE_SECRET_KEYS,
        Document,
        ManifestError,
        containers,
        load_documents,
        metadata,
        run_kustomize,
        workload_pod_spec,
    )

DEFAULT_OVERLAY = Path("deploy/kubernetes/overlays/production")
SERVICE_SECRET = "aida-service-secrets"
EXTERNAL_SECRET_NAMES = (SERVICE_SECRET, FORWARDER_SECRET)
SECRET_STORE_KIND = "ClusterSecretStore"
SECRET_STORE_NAME = "aida-secrets"
DEFAULT_DENY_POLICY = "aida-default-deny"
APP_EGRESS_POLICY = "aida-app-egress"
FORWARDER_EGRESS_POLICY = "aida-policy-report-forwarder-egress"
LINK_LOCAL_CIDR = ipaddress.IPv4Network("169.254.0.0/16")
PRIVATE_CIDRS = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)
PUBLIC_ANY = ipaddress.IPv4Network("0.0.0.0/0")
MIN_PRIVATE_PREFIX = 24
PUBLIC_ALLOWED_PORTS = frozenset({22, 443})
PRIVATE_ALLOWED_PORTS = frozenset({5432, 443})
IN_CLUSTER_NAME_PREFIXES = (
    "aida-postgres",
    "aida-object-store",
    "aida-offsite-backup",
    "aida-restore-drill",
    "aida-restore-scratch",
    "aida-artifact-retention",
)
IN_CLUSTER_COMPONENTS = frozenset({"database", "backup", "restore", "retention", "offsite"})
IN_CLUSTER_PART_OF = frozenset({"ai-devsecops-backup", "ai-devsecops-data"})
IN_CLUSTER_IMAGE_MARKERS = ("postgres", "versitygw", "minio")
MAX_FAILURE_DETAILS = 100
CHECKS = ("ingress", "external_secrets", "in_cluster_data", "network_egress")

_PLACEHOLDER_MARKERS = (
    "placeholder",
    "replace-me",
    "replace_me",
    "replaceme",
    "change-me",
    "change_me",
    "changeme",
    "your-domain",
    "yourdomain",
    "todo",
    "tbd",
    "dummy",
    "<",
    ">",
    "${",
    "{{",
    "}}",
)
_PLACEHOLDER_TOKENS = frozenset(
    {"placeholder", "replace", "changeme", "todo", "tbd", "dummy", "example"}
)
_RESERVED_DOMAINS = frozenset({"example.com", "example.net", "example.org", "localhost"})
_RESERVED_DOMAIN_SUFFIXES = (
    ".example.com",
    ".example.net",
    ".example.org",
    ".example",
    ".invalid",
    ".test",
    ".localhost",
)
_DNS_HOST_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$"
)
_K8S_OBJECT_NAME_RE = re.compile(r"^[a-z0-9](?:[-a-z0-9.]{0,251}[a-z0-9])?$")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")


@dataclass(frozen=True)
class Failure:
    check: str
    message: str

    def as_dict(self) -> dict[str, str]:
        return {"check": self.check, "message": self.message}


def _display(value: Any, *, limit: int = 160) -> str:
    if not isinstance(value, str):
        return repr(value)[:limit]
    cleaned = " ".join(_CONTROL_CHARS_RE.sub(" ", value).split())
    return cleaned[:limit]


def _is_placeholder(value: str) -> bool:
    text = value.strip().lower()
    if not text:
        return True
    if text in _RESERVED_DOMAINS:
        return True
    if any(text.endswith(suffix) for suffix in _RESERVED_DOMAIN_SUFFIXES):
        return True
    if any(marker in text for marker in _PLACEHOLDER_MARKERS):
        return True
    tokens = re.split(r"[^a-z0-9]+", text)
    return any(token in _PLACEHOLDER_TOKENS for token in tokens)


def _documents_of_kind(documents: Sequence[Document], kind: str) -> list[Document]:
    return [document for document in documents if document.value.get("kind") == kind]


def _name(document: Document) -> str:
    raw = metadata(document).get("name")
    return raw if isinstance(raw, str) else ""


def _add_failure(failures: list[Failure], check: str, message: str) -> None:
    failures.append(Failure(check=check, message=message))


def _validate_host(host: Any, *, location: str, failures: list[Failure]) -> str | None:
    if not isinstance(host, str) or not host.strip():
        _add_failure(failures, "ingress", f"{location} must be a concrete DNS hostname")
        return None
    if host != host.strip() or host != host.lower() or not _DNS_HOST_RE.fullmatch(host):
        _add_failure(
            failures,
            "ingress",
            f"{location} must be a concrete lowercase DNS hostname, got {_display(host)!r}",
        )
        return None
    if _is_placeholder(host):
        _add_failure(
            failures,
            "ingress",
            f"{location} {host!r} is still a placeholder hostname",
        )
        return None
    return host


def _check_ingress(documents: Sequence[Document], failures: list[Failure]) -> None:
    ingresses = _documents_of_kind(documents, "Ingress")
    if not ingresses:
        _add_failure(failures, "ingress", "no production Ingress resource was found")
        return
    if len(ingresses) != 1:
        _add_failure(
            failures,
            "ingress",
            f"expected exactly one production Ingress, found {len(ingresses)}",
        )
    for ingress in ingresses:
        name = _name(ingress) or "<unnamed>"
        spec = ingress.value.get("spec")
        if not isinstance(spec, dict):
            _add_failure(failures, "ingress", f"Ingress/{name} has no spec")
            continue
        tls = spec.get("tls")
        tls_hosts: set[str] = set()
        saw_tls_secret = False
        if not isinstance(tls, list) or not tls:
            _add_failure(
                failures,
                "ingress",
                f"Ingress/{name} must define a TLS block with a configured secret",
            )
        else:
            for index, block in enumerate(tls):
                if not isinstance(block, dict):
                    _add_failure(
                        failures, "ingress", f"Ingress/{name} tls[{index}] must be an object"
                    )
                    continue
                secret_name = block.get("secretName")
                if not isinstance(secret_name, str) or not secret_name.strip():
                    _add_failure(
                        failures,
                        "ingress",
                        f"Ingress/{name} tls[{index}] has no configured TLS secretName",
                    )
                elif not _K8S_OBJECT_NAME_RE.fullmatch(secret_name) or _is_placeholder(secret_name):
                    _add_failure(
                        failures,
                        "ingress",
                        f"Ingress/{name} tls[{index}] has an invalid or placeholder TLS "
                        f"secretName {_display(secret_name)!r}",
                    )
                else:
                    saw_tls_secret = True
                hosts = block.get("hosts")
                if not isinstance(hosts, list) or not hosts:
                    _add_failure(
                        failures,
                        "ingress",
                        f"Ingress/{name} tls[{index}] must list at least one TLS host",
                    )
                    continue
                for host_index, raw_host in enumerate(hosts):
                    host = _validate_host(
                        raw_host,
                        location=f"Ingress/{name} tls[{index}].hosts[{host_index}]",
                        failures=failures,
                    )
                    if host is not None:
                        tls_hosts.add(host)
            if not saw_tls_secret:
                _add_failure(
                    failures,
                    "ingress",
                    f"Ingress/{name} must reference a configured TLS secret",
                )
        rules = spec.get("rules")
        if not isinstance(rules, list) or not rules:
            _add_failure(failures, "ingress", f"Ingress/{name} must define at least one rule")
            continue
        for index, rule in enumerate(rules):
            if not isinstance(rule, dict):
                _add_failure(failures, "ingress", f"Ingress/{name} rules[{index}] is invalid")
                continue
            host = _validate_host(
                rule.get("host"),
                location=f"Ingress/{name} rules[{index}].host",
                failures=failures,
            )
            if host is not None and host not in tls_hosts:
                _add_failure(
                    failures,
                    "ingress",
                    f"Ingress/{name} rule host {host!r} is not covered by a configured TLS block",
                )


def _external_secret_key_failure(name: str, message: str, failures: list[Failure]) -> None:
    _add_failure(failures, "external_secrets", f"ExternalSecret/{name} {message}")


def _check_external_secrets(documents: Sequence[Document], failures: list[Failure]) -> None:
    plaintext_secrets = _documents_of_kind(documents, "Secret")
    if plaintext_secrets:
        names = ", ".join(sorted({_display(_name(doc), limit=80) for doc in plaintext_secrets}))
        _add_failure(
            failures,
            "external_secrets",
            f"plaintext Secret manifests are not allowed in production: {names}",
        )

    external_secrets = _documents_of_kind(documents, "ExternalSecret")
    by_name: dict[str, Document] = {}
    for document in external_secrets:
        name = _name(document)
        if not name:
            _add_failure(failures, "external_secrets", "ExternalSecret is missing metadata.name")
            continue
        if name in by_name:
            _add_failure(failures, "external_secrets", f"duplicate ExternalSecret/{_display(name)}")
            continue
        by_name[name] = document

    expected = set(EXTERNAL_SECRET_NAMES)
    missing = sorted(expected - set(by_name))
    unexpected = sorted(set(by_name) - expected)
    if missing:
        _add_failure(
            failures,
            "external_secrets",
            f"missing production ExternalSecret(s): {', '.join(missing)}",
        )
    if unexpected:
        _add_failure(
            failures,
            "external_secrets",
            f"unexpected production ExternalSecret(s): {', '.join(_display(item) for item in unexpected)}",
        )

    for name in EXTERNAL_SECRET_NAMES:
        secret_document = by_name.get(name)
        if secret_document is None:
            continue
        spec = secret_document.value.get("spec")
        if not isinstance(spec, dict):
            _external_secret_key_failure(name, "has no spec", failures)
            continue
        store_ref = spec.get("secretStoreRef")
        if (
            not isinstance(store_ref, dict)
            or store_ref.get("kind") != SECRET_STORE_KIND
            or store_ref.get("name") != SECRET_STORE_NAME
        ):
            _external_secret_key_failure(
                name,
                f"must reference {SECRET_STORE_KIND}/{SECRET_STORE_NAME}",
                failures,
            )
        target = spec.get("target")
        if not isinstance(target, dict) or target.get("name") != name:
            _external_secret_key_failure(name, f"must own Secret {name!r}", failures)
        if spec.get("dataFrom"):
            _external_secret_key_failure(
                name,
                "must not use dataFrom; map explicit remote keys through spec.data",
                failures,
            )
        data = spec.get("data")
        if not isinstance(data, list) or not data:
            _external_secret_key_failure(name, "must map secret keys through spec.data", failures)
            continue
        mapped: dict[str, str] = {}
        for index, item in enumerate(data):
            if not isinstance(item, dict):
                _external_secret_key_failure(name, f"data[{index}] must be an object", failures)
                continue
            secret_key = item.get("secretKey")
            remote_ref = item.get("remoteRef")
            remote_key = remote_ref.get("key") if isinstance(remote_ref, dict) else None
            if not isinstance(secret_key, str) or not secret_key.strip():
                _external_secret_key_failure(name, f"data[{index}] has no secretKey", failures)
                continue
            if secret_key in mapped:
                _external_secret_key_failure(
                    name, f"maps secretKey {_display(secret_key)!r} more than once", failures
                )
                continue
            if not isinstance(remote_key, str) or not remote_key.strip():
                _external_secret_key_failure(name, f"data[{index}] has no remoteRef.key", failures)
                continue
            if _is_placeholder(remote_key):
                _external_secret_key_failure(
                    name,
                    f"remoteRef.key {_display(remote_key)!r} is a placeholder",
                    failures,
                )
                continue
            mapped[secret_key] = remote_key
        if name == SERVICE_SECRET:
            for key in SERVICE_SECRET_KEYS:
                if key not in mapped:
                    _external_secret_key_failure(name, f"must map {key}", failures)
        else:
            if set(mapped) != set(FORWARDER_SECRET_KEYS):
                _external_secret_key_failure(
                    name,
                    "must map only AIDA_API_URL, AIDA_TENANT, and AIDA_API_TOKEN",
                    failures,
                )
        if len(set(mapped.values())) != len(mapped):
            _external_secret_key_failure(name, "must use distinct remote keys", failures)


def _check_in_cluster_data(documents: Sequence[Document], failures: list[Failure]) -> None:
    for document in documents:
        kind = document.value.get("kind")
        if not isinstance(kind, str):
            continue
        name = _name(document)
        name_lower = name.lower()
        labels = metadata(document).get("labels")
        labels = labels if isinstance(labels, dict) else {}
        reasons: list[str] = []
        if any(name_lower.startswith(prefix) for prefix in IN_CLUSTER_NAME_PREFIXES):
            reasons.append(
                "resource name belongs to an in-cluster "
                "data/backup/offsite/restore/retention component"
            )
        app_name = labels.get("app.kubernetes.io/name")
        if isinstance(app_name, str) and any(
            app_name.lower().startswith(prefix) for prefix in IN_CLUSTER_NAME_PREFIXES
        ):
            reasons.append(
                "app.kubernetes.io/name labels an in-cluster "
                "data/backup/offsite/restore/retention component"
            )
        component = labels.get("app.kubernetes.io/component")
        if isinstance(component, str) and component.lower() in IN_CLUSTER_COMPONENTS:
            reasons.append(f"component label {component!r} is not allowed in production")
        part_of = labels.get("app.kubernetes.io/part-of")
        if isinstance(part_of, str) and part_of.lower() in IN_CLUSTER_PART_OF:
            reasons.append(f"part-of label {part_of!r} is not allowed in production")
        pod_spec = workload_pod_spec(document)
        if isinstance(pod_spec, dict):
            for container, _ in containers(pod_spec):
                image = container.get("image")
                if not isinstance(image, str):
                    continue
                lowered = image.lower()
                if any(marker in lowered for marker in IN_CLUSTER_IMAGE_MARKERS):
                    reasons.append("workload image is an in-cluster data/backup image")
                    break
        if reasons:
            identifier = _display(name, limit=120) if name else "<unnamed>"
            reason = "; ".join(dict.fromkeys(reasons))
            _add_failure(
                failures,
                "in_cluster_data",
                f"{_display(kind, limit=64)}/{identifier} is not allowed: {reason}",
            )


def _parse_ports(
    rule: dict[str, Any],
    *,
    policy_name: str,
    rule_index: int,
    failures: list[Failure],
) -> set[tuple[str, int]] | None:
    raw_ports = rule.get("ports")
    if not isinstance(raw_ports, list) or not raw_ports:
        _add_failure(
            failures,
            "network_egress",
            f"{policy_name} egress[{rule_index}] must declare explicit ports",
        )
        return None
    ports: set[tuple[str, int]] = set()
    valid = True
    for entry in raw_ports:
        if not isinstance(entry, dict):
            _add_failure(
                failures,
                "network_egress",
                f"{policy_name} egress[{rule_index}] has an invalid port entry",
            )
            valid = False
            continue
        port = entry.get("port")
        protocol = entry.get("protocol", "TCP")
        if (
            isinstance(port, bool)
            or not isinstance(port, int)
            or not 1 <= port <= 65535
            or not isinstance(protocol, str)
        ):
            _add_failure(
                failures,
                "network_egress",
                f"{policy_name} egress[{rule_index}] has an invalid port entry",
            )
            valid = False
            continue
        if "endPort" in entry:
            _add_failure(
                failures,
                "network_egress",
                f"{policy_name} egress[{rule_index}] must not use port ranges",
            )
            valid = False
            continue
        ports.add((protocol.upper(), port))
    return ports if valid else None


def _selector_is_broad(selector: Any) -> bool:
    if not isinstance(selector, dict):
        return True
    match_labels = selector.get("matchLabels")
    match_expressions = selector.get("matchExpressions")
    has_labels = isinstance(match_labels, dict) and bool(match_labels)
    has_expressions = isinstance(match_expressions, list) and bool(match_expressions)
    return not (has_labels or has_expressions)


def _parse_exceptions(
    block: dict[str, Any],
    *,
    policy_name: str,
    failures: list[Failure],
) -> list[ipaddress.IPv4Network] | None:
    raw_except = block.get("except", [])
    if raw_except is None:
        raw_except = []
    if not isinstance(raw_except, list):
        _add_failure(
            failures,
            "network_egress",
            f"{policy_name} egress ipBlock except must be a list",
        )
        return None
    parsed: list[ipaddress.IPv4Network] = []
    for value in raw_except:
        if not isinstance(value, str):
            _add_failure(
                failures,
                "network_egress",
                f"{policy_name} egress ipBlock except entries must be CIDR strings",
            )
            return None
        try:
            parsed_network = ipaddress.ip_network(value, strict=False)
        except ValueError:
            _add_failure(
                failures,
                "network_egress",
                f"{policy_name} egress ipBlock has invalid exception CIDR {_display(value)!r}",
            )
            return None
        if not isinstance(parsed_network, ipaddress.IPv4Network):
            _add_failure(
                failures,
                "network_egress",
                f"{policy_name} egress ipBlock exception {_display(value)!r} is not IPv4",
            )
            return None
        parsed.append(parsed_network)
    return parsed


def _evaluate_ip_block(
    policy_name: str,
    ports: set[tuple[str, int]] | None,
    block: Any,
    failures: list[Failure],
) -> tuple[set[int], bool]:
    if not isinstance(block, dict):
        _add_failure(
            failures,
            "network_egress",
            f"{policy_name} egress ipBlock entry must be an object",
        )
        return set(), False
    raw_cidr = block.get("cidr")
    if not isinstance(raw_cidr, str) or not raw_cidr.strip():
        _add_failure(
            failures,
            "network_egress",
            f"{policy_name} egress ipBlock must declare a CIDR",
        )
        return set(), False
    try:
        parsed_cidr = ipaddress.ip_network(raw_cidr, strict=False)
    except ValueError:
        _add_failure(
            failures,
            "network_egress",
            f"{policy_name} egress has invalid CIDR {_display(raw_cidr)!r}",
        )
        return set(), False
    if not isinstance(parsed_cidr, ipaddress.IPv4Network):
        _add_failure(
            failures,
            "network_egress",
            f"{policy_name} egress CIDR {_display(raw_cidr)!r} must be IPv4",
        )
        return set(), False
    network = parsed_cidr
    exceptions = _parse_exceptions(block, policy_name=policy_name, failures=failures)
    if exceptions is None or ports is None:
        return set(), False

    if policy_name == FORWARDER_EGRESS_POLICY and not any(
        network.subnet_of(root) for root in PRIVATE_CIDRS
    ):
        _add_failure(
            failures,
            "network_egress",
            f"{policy_name} must use only a single-host private Kubernetes API route, "
            f"found {raw_cidr}",
        )
        return set(), False
    if network == PUBLIC_ANY:
        for root in (*PRIVATE_CIDRS, LINK_LOCAL_CIDR):
            if not any(root.subnet_of(item) for item in exceptions):
                _add_failure(
                    failures,
                    "network_egress",
                    f"{policy_name} public egress must exclude {root}",
                )
        for protocol, port in sorted(ports):
            if protocol != "TCP" or port not in PUBLIC_ALLOWED_PORTS:
                _add_failure(
                    failures,
                    "network_egress",
                    f"{policy_name} public egress may allow only TCP 22 and 443, "
                    f"found {protocol} {port}",
                )
        return set(), True
    if network.overlaps(LINK_LOCAL_CIDR):
        _add_failure(
            failures,
            "network_egress",
            f"{policy_name} egress CIDR {raw_cidr} must not allow the metadata/link-local "
            f"range {LINK_LOCAL_CIDR}",
        )
        return set(), False

    overlapping_roots = [root for root in PRIVATE_CIDRS if network.overlaps(root)]
    if overlapping_roots:
        matched = next(
            (root for root in overlapping_roots if network.subnet_of(root)),
            None,
        )
        if matched is None or len(overlapping_roots) > 1:
            _add_failure(
                failures,
                "network_egress",
                f"{policy_name} egress CIDR {raw_cidr} must stay within one narrowed "
                "private endpoint range",
            )
            return set(), False
        if network == matched or network.prefixlen < MIN_PRIVATE_PREFIX:
            _add_failure(
                failures,
                "network_egress",
                f"{policy_name} private egress CIDR {raw_cidr} is broader than the "
                f"narrowed /{MIN_PRIVATE_PREFIX} bound; replace the placeholder with the "
                "exact endpoint range",
            )
            return set(), False
        allowed_private_ports: set[int] = set()
        for protocol, port in sorted(ports):
            if protocol != "TCP" or port not in PRIVATE_ALLOWED_PORTS:
                _add_failure(
                    failures,
                    "network_egress",
                    f"{policy_name} private egress {raw_cidr} may allow only TCP 5432 "
                    f"and 443, found {protocol} {port}",
                )
            else:
                allowed_private_ports.add(port)
        if policy_name == FORWARDER_EGRESS_POLICY:
            if network.prefixlen != 32:
                _add_failure(
                    failures,
                    "network_egress",
                    f"{policy_name} Kubernetes API egress CIDR {raw_cidr} must be a "
                    "single-host /32 route",
                )
            if ports != {("TCP", 443)}:
                _add_failure(
                    failures,
                    "network_egress",
                    f"{policy_name} Kubernetes API egress {raw_cidr} must allow only TCP 443",
                )
        return allowed_private_ports, False

    for protocol, port in sorted(ports):
        if protocol != "TCP" or port not in PUBLIC_ALLOWED_PORTS:
            _add_failure(
                failures,
                "network_egress",
                f"{policy_name} public egress {raw_cidr} may allow only TCP 22 and 443, "
                f"found {protocol} {port}",
            )
    return set(), True


def _check_network_policies(documents: Sequence[Document], failures: list[Failure]) -> None:
    policies = _documents_of_kind(documents, "NetworkPolicy")
    by_name: dict[str, Document] = {}
    for document in policies:
        name = _name(document)
        if not name:
            _add_failure(failures, "network_egress", "NetworkPolicy is missing metadata.name")
            continue
        if name in by_name:
            _add_failure(
                failures,
                "network_egress",
                f"duplicate NetworkPolicy/{_display(name)}",
            )
            continue
        by_name[name] = document

    for required in (DEFAULT_DENY_POLICY, APP_EGRESS_POLICY, FORWARDER_EGRESS_POLICY):
        if required not in by_name:
            _add_failure(
                failures,
                "network_egress",
                f"missing required production NetworkPolicy {required}",
            )

    default_deny = by_name.get(DEFAULT_DENY_POLICY)
    if default_deny is not None:
        spec = default_deny.value.get("spec")
        spec = spec if isinstance(spec, dict) else {}
        policy_types = spec.get("policyTypes")
        if (
            spec.get("podSelector") != {}
            or not isinstance(policy_types, list)
            or not {
                "Ingress",
                "Egress",
            }
            <= set(policy_types)
        ):
            _add_failure(
                failures,
                "network_egress",
                f"{DEFAULT_DENY_POLICY} must select all pods and deny ingress and egress",
            )

    app_private_ports: set[int] = set()
    saw_app_public_rule = False
    for document in policies:
        policy_name = _name(document) or "<unnamed>"
        spec = document.value.get("spec")
        if not isinstance(spec, dict):
            _add_failure(
                failures,
                "network_egress",
                f"NetworkPolicy/{_display(policy_name)} has no spec",
            )
            continue
        egress = spec.get("egress", [])
        if egress is None:
            egress = []
        if not isinstance(egress, list):
            _add_failure(
                failures,
                "network_egress",
                f"NetworkPolicy/{_display(policy_name)} egress must be a list",
            )
            continue
        for rule_index, rule in enumerate(egress):
            if not isinstance(rule, dict):
                _add_failure(
                    failures,
                    "network_egress",
                    f"{_display(policy_name)} egress[{rule_index}] must be an object",
                )
                continue
            ports = _parse_ports(
                rule,
                policy_name=_display(policy_name),
                rule_index=rule_index,
                failures=failures,
            )
            destinations = rule.get("to")
            if not isinstance(destinations, list) or not destinations:
                _add_failure(
                    failures,
                    "network_egress",
                    f"{_display(policy_name)} egress[{rule_index}] must declare explicit "
                    "destinations",
                )
                continue
            for peer_index, peer in enumerate(destinations):
                if not isinstance(peer, dict):
                    _add_failure(
                        failures,
                        "network_egress",
                        f"{_display(policy_name)} egress[{rule_index}] peer[{peer_index}] "
                        "must be an object",
                    )
                    continue
                if "ipBlock" in peer:
                    allowed_private_ports, is_public = _evaluate_ip_block(
                        policy_name,
                        ports,
                        peer.get("ipBlock"),
                        failures,
                    )
                    if policy_name == APP_EGRESS_POLICY:
                        app_private_ports.update(allowed_private_ports)
                        saw_app_public_rule = saw_app_public_rule or is_public
                    continue
                if "namespaceSelector" in peer and _selector_is_broad(
                    peer.get("namespaceSelector")
                ):
                    _add_failure(
                        failures,
                        "network_egress",
                        f"{_display(policy_name)} egress[{rule_index}] peer[{peer_index}] "
                        "namespaceSelector is broad; require explicit matchLabels or "
                        "matchExpressions",
                    )
                if "podSelector" in peer and _selector_is_broad(peer.get("podSelector")):
                    _add_failure(
                        failures,
                        "network_egress",
                        f"{_display(policy_name)} egress[{rule_index}] peer[{peer_index}] "
                        "podSelector is broad; require explicit matchLabels or matchExpressions",
                    )
                if "namespaceSelector" not in peer and "podSelector" not in peer:
                    _add_failure(
                        failures,
                        "network_egress",
                        f"{_display(policy_name)} egress[{rule_index}] peer[{peer_index}] "
                        "must define ipBlock, podSelector, or namespaceSelector",
                    )

    if APP_EGRESS_POLICY in by_name:
        for port in (5432, 443):
            if port not in app_private_ports:
                _add_failure(
                    failures,
                    "network_egress",
                    f"{APP_EGRESS_POLICY} must include a narrowed private endpoint egress "
                    f"rule for TCP {port}",
                )
        if not saw_app_public_rule:
            _add_failure(
                failures,
                "network_egress",
                f"{APP_EGRESS_POLICY} must include the bounded public HTTPS/SSH egress rule",
            )


def evaluate_production_readiness(
    documents: Sequence[Document],
    *,
    source: str = "manifests",
    now: datetime | None = None,
) -> dict[str, Any]:
    """Evaluate production readiness and return a bounded JSON-serializable summary."""
    current = datetime.now(UTC) if now is None else now.astimezone(UTC)
    failures: list[Failure] = []
    _check_ingress(documents, failures)
    _check_external_secrets(documents, failures)
    _check_in_cluster_data(documents, failures)
    _check_network_policies(documents, failures)
    counts = {check: 0 for check in CHECKS}
    for failure in failures:
        counts[failure.check] = counts.get(failure.check, 0) + 1
    return {
        "ok": not failures,
        "decision": "pass" if not failures else "fail",
        "evaluated_at": current.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source": _display(source, limit=240),
        "documents": len(documents),
        "checks": {
            check: {"ok": counts[check] == 0, "failure_count": counts[check]} for check in CHECKS
        },
        "failures": [failure.as_dict() for failure in failures[:MAX_FAILURE_DETAILS]],
        "failure_count": len(failures),
    }


def _error_summary(source: str, message: str, *, now: datetime | None = None) -> dict[str, Any]:
    current = datetime.now(UTC) if now is None else now.astimezone(UTC)
    return {
        "ok": False,
        "decision": "fail",
        "evaluated_at": current.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source": _display(source, limit=240),
        "documents": 0,
        "checks": {check: {"ok": False, "failure_count": 0} for check in CHECKS},
        "failures": [{"check": "input", "message": _display(message, limit=500)}],
        "failure_count": 1,
    }


def _emit(summary: dict[str, Any]) -> None:
    print(json.dumps(summary, sort_keys=True))
    if not summary["ok"]:
        for failure in summary["failures"]:
            print(
                f"production preflight failed [{failure['check']}]: {failure['message']}",
                file=sys.stderr,
            )
        remaining = summary.get("failure_count", 0) - len(summary["failures"])
        if remaining > 0:
            print(
                f"production preflight failed: {remaining} additional failure(s) omitted",
                file=sys.stderr,
            )


def _load_inputs(args: argparse.Namespace) -> tuple[list[Document], str]:
    if args.inputs:
        documents: list[Document] = []
        labels: list[str] = []
        stdin_used = False
        for source in args.inputs:
            if source == "-":
                if stdin_used:
                    raise ManifestError("stdin may be read only once")
                stdin_used = True
                text = sys.stdin.read()
                label = "<stdin>"
            else:
                path = Path(source)
                text = path.read_text(encoding="utf-8")
                label = str(path)
            documents.extend(load_documents(text, label))
            labels.append(label)
        return documents, ", ".join(labels)
    rendered = run_kustomize(args.kustomize, args.overlay)
    return load_documents(rendered, str(args.overlay)), str(args.overlay)


def _input_error_message(exc: BaseException) -> str:
    """Return a bounded input error without echoing manifest content."""
    if isinstance(exc, ManifestError):
        return f"cannot read production manifests: {type(exc).__name__}: {exc}"
    if isinstance(exc, yaml.YAMLError):
        mark = getattr(exc, "problem_mark", None)
        line = getattr(mark, "line", None)
        column = getattr(mark, "column", None)
        if isinstance(line, int) and isinstance(column, int):
            return (
                "cannot read production manifests: invalid YAML/JSON at "
                f"line {line + 1}, column {column + 1}"
            )
        return "cannot read production manifests: invalid YAML/JSON"
    if isinstance(exc, OSError):
        detail = exc.strerror or "I/O error"
        return f"cannot read production manifests: {type(exc).__name__}: {detail}"
    return f"cannot read production manifests: {type(exc).__name__}"


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "inputs",
        nargs="*",
        default=None,
        help=(
            "rendered production manifest files (YAML/JSON); use '-' for stdin. "
            "Omit to render --overlay with Kustomize."
        ),
    )
    parser.add_argument("--kustomize", default="kustomize")
    parser.add_argument("--overlay", type=Path, default=DEFAULT_OVERLAY)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    input_source = ", ".join(args.inputs) if args.inputs else str(args.overlay)
    try:
        documents, source = _load_inputs(args)
    except (OSError, UnicodeError, yaml.YAMLError, ManifestError) as exc:
        _emit(_error_summary(input_source, _input_error_message(exc)))
        return 1
    summary = evaluate_production_readiness(documents, source=source)
    _emit(summary)
    return 0 if summary["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
