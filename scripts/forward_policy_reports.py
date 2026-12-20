"""Forward Kyverno PolicyReports to the tenant-scoped security service API.

The script uses only the Python standard library so it can run from a laptop,
CI job, or a scheduled Kubernetes CronJob. It can read kubectl output from files
or stdin, or with ``--from-cluster`` list PolicyReports through the Kubernetes
API using a projected ServiceAccount token. It treats report content as
untrusted admission data: only bounded, control-character-free fields are
forwarded, and raw report metadata, labels, and rule properties are dropped
before the API sees them.

Example (manual file input)::

    kubectl get policyreport -n ai-devsecops-staging -o json \\
      | python scripts/forward_policy_reports.py \\
          --api-url http://127.0.0.1:8080 \\
          --tenant demo \\
          --token "$AIDA_API_TOKEN"

Example (in-cluster CronJob, strict report-format handling)::

    python /app/scripts/forward_policy_reports.py --from-cluster --strict
"""

from __future__ import annotations

import argparse
import json
import os
import re
import ssl
import sys
import urllib.error
import urllib.request
from collections.abc import Iterator, Mapping, Sequence
from pathlib import Path
from typing import Any
from urllib.parse import quote

POLICY_RESULTS = frozenset({"pass", "fail", "warn", "error", "skip"})
MAX_BATCH_REPORTS = 100
MAX_RESULTS_PER_REPORT = 500
MAX_MESSAGE_LENGTH = 2000
SERVICE_ACCOUNT_DIR = Path("/var/run/secrets/kubernetes.io/serviceaccount")
MAX_KUBERNETES_LIST_PAGES = 20
MAX_KUBERNETES_LIST_ITEMS = 2000
MAX_KUBERNETES_LIST_BYTES = 8 * 1024 * 1024

_API_VERSION_RE = re.compile(r"^wgpolicyk8s\.io/[a-z0-9]+$")
_DNS_SUBDOMAIN_RE = re.compile(r"^[a-z0-9](?:[-a-z0-9.]*[a-z0-9])?$")
_DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[-a-z0-9]*[a-z0-9])?$")
_POLICY_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$")
_POLICY_RULE_RE = re.compile(r"^(?:[A-Za-z0-9][A-Za-z0-9._:/-]{0,127})?$")
_SEVERITY_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")


class PolicyReportFormatError(ValueError):
    """Raised when an input document cannot be normalized for forwarding."""


class PolicyReportForwardError(RuntimeError):
    """Raised when the service API rejects or cannot receive a batch."""


def sanitize_text(value: Any, *, limit: int) -> str:
    """Collapse whitespace and strip control characters from untrusted text."""
    if not isinstance(value, str):
        return ""
    cleaned = " ".join(_CONTROL_CHARS_RE.sub(" ", value).split())
    return cleaned[:limit]


def _required_match(value: Any, pattern: re.Pattern[str], *, field: str, limit: int) -> str:
    if not isinstance(value, str):
        raise PolicyReportFormatError(f"{field} must be a string")
    cleaned = sanitize_text(value, limit=limit)
    if not cleaned or not pattern.match(cleaned):
        raise PolicyReportFormatError(f"{field} is not valid")
    return cleaned


def _optional_field(value: Any, *, limit: int) -> str | None:
    cleaned = sanitize_text(value, limit=limit)
    return cleaned or None


def _normalize_scope(value: Any) -> dict[str, str | None]:
    if not isinstance(value, Mapping):
        return {"api_version": None, "kind": None, "name": None, "namespace": None}
    return {
        "api_version": _optional_field(value.get("apiVersion"), limit=120),
        "kind": _optional_field(value.get("kind"), limit=120),
        "name": _optional_field(value.get("name"), limit=253),
        "namespace": _optional_field(value.get("namespace"), limit=64),
    }


def _normalize_result(value: Any) -> dict[str, str | None]:
    if not isinstance(value, Mapping):
        raise PolicyReportFormatError("policy result must be an object")
    policy = _required_match(value.get("policy"), _POLICY_NAME_RE, field="result.policy", limit=128)
    rule_value = value.get("rule", "")
    rule = sanitize_text(rule_value, limit=128) if rule_value is not None else ""
    if not _POLICY_RULE_RE.match(rule):
        raise PolicyReportFormatError("result.rule is not valid")
    raw_result = value.get("result")
    if not isinstance(raw_result, str) or raw_result not in POLICY_RESULTS:
        raise PolicyReportFormatError("result.result is not a Kyverno result value")
    severity = _optional_field(value.get("severity"), limit=32)
    if severity is not None and not _SEVERITY_RE.match(severity):
        severity = None
    return {
        "policy": policy,
        "rule": rule,
        "result": raw_result,
        "severity": severity,
        "message": sanitize_text(value.get("message"), limit=MAX_MESSAGE_LENGTH),
    }


def normalize_report(document: Any) -> dict[str, Any]:
    """Extract and sanitize the bounded fields accepted by the ingest API."""
    if not isinstance(document, Mapping):
        raise PolicyReportFormatError("report must be an object")
    kind = document.get("kind")
    if kind not in {"PolicyReport", "ClusterPolicyReport"}:
        raise PolicyReportFormatError("document kind is not a policy report")
    api_version = _required_match(
        document.get("apiVersion"),
        _API_VERSION_RE,
        field="apiVersion",
        limit=120,
    )
    metadata = document.get("metadata")
    if not isinstance(metadata, Mapping):
        raise PolicyReportFormatError("report metadata must be an object")
    name = _required_match(
        metadata.get("name"),
        _DNS_SUBDOMAIN_RE,
        field="metadata.name",
        limit=253,
    )
    if kind == "PolicyReport":
        namespace: str | None = _required_match(
            metadata.get("namespace"),
            _DNS_LABEL_RE,
            field="metadata.namespace",
            limit=63,
        )
    else:
        namespace = None

    raw_results = document.get("results", [])
    if raw_results is None:
        raw_results = []
    if not isinstance(raw_results, list):
        raise PolicyReportFormatError("report results must be a list")
    if len(raw_results) > MAX_RESULTS_PER_REPORT:
        raise PolicyReportFormatError(f"report has more than {MAX_RESULTS_PER_REPORT} results")
    return {
        "api_version": api_version,
        "kind": kind,
        "name": name,
        "namespace": namespace,
        "scope": _normalize_scope(document.get("scope")),
        "results": [_normalize_result(item) for item in raw_results],
    }


def iter_documents(payload: Any) -> Iterator[Any]:
    """Yield report documents from a bare object, list, or Kubernetes List."""
    if isinstance(payload, list):
        yield from payload
        return
    if isinstance(payload, Mapping) and payload.get("kind") == "List":
        items = payload.get("items", [])
        if not isinstance(items, list):
            raise PolicyReportFormatError("List items must be a list")
        yield from items
        return
    yield payload


def normalize_documents(
    payload: Any,
    *,
    namespaces: frozenset[str] | None = None,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Normalize report documents and collect bounded skip reasons."""
    reports: list[dict[str, Any]] = []
    skipped: list[str] = []
    seen: set[tuple[str, str | None, str]] = set()
    for index, document in enumerate(iter_documents(payload)):
        try:
            report = normalize_report(document)
        except PolicyReportFormatError as exc:
            skipped.append(f"document[{index}]: {exc}")
            continue
        if namespaces is not None and (
            report["kind"] == "ClusterPolicyReport" or report["namespace"] not in namespaces
        ):
            skipped.append(f"document[{index}]: namespace excluded")
            continue
        key = (report["kind"], report["namespace"], report["name"])
        if key in seen:
            skipped.append(f"document[{index}]: duplicate report key")
            continue
        seen.add(key)
        reports.append(report)
    return reports, skipped


def chunked(
    items: Sequence[dict[str, Any]], size: int = MAX_BATCH_REPORTS
) -> Iterator[list[dict[str, Any]]]:
    """Yield report batches within the API's per-request limit."""
    for start in range(0, len(items), size):
        yield list(items[start : start + size])


def post_batch(
    *,
    url: str,
    token: str,
    reports: Sequence[dict[str, Any]],
    timeout: float = 30.0,
    opener: Any = None,
) -> dict[str, Any]:
    """Send one report batch to the ingest endpoint."""
    body = json.dumps({"reports": list(reports)}, separators=(",", ":")).encode("utf-8")
    request = urllib.request.Request(
        url,
        data=body,
        method="POST",
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "aida-policy-report-forwarder/1.0",
        },
    )
    open_url = urllib.request.urlopen if opener is None else opener
    try:
        with open_url(request, timeout=timeout) as response:
            raw = response.read()
    except urllib.error.HTTPError as exc:
        detail = ""
        try:
            payload = json.loads(exc.read().decode("utf-8", errors="replace"))
            if isinstance(payload, Mapping) and isinstance(payload.get("detail"), str):
                detail = sanitize_text(payload["detail"], limit=240)
        except (OSError, ValueError):
            detail = ""
        suffix = f": {detail}" if detail else ""
        raise PolicyReportForwardError(f"service API returned HTTP {exc.code}{suffix}") from None
    except (urllib.error.URLError, OSError) as exc:
        reason = getattr(exc, "reason", exc)
        raise PolicyReportForwardError(
            f"cannot reach service API: {sanitize_text(str(reason), limit=200)}"
        ) from None
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise PolicyReportForwardError("service API returned invalid JSON") from None
    if not isinstance(parsed, dict):
        raise PolicyReportForwardError("service API returned an unexpected response")
    return parsed


def _kubernetes_api_url() -> str:
    host = os.environ.get("KUBERNETES_SERVICE_HOST", "").strip()
    port = (
        os.environ.get("KUBERNETES_SERVICE_PORT_HTTPS")
        or os.environ.get("KUBERNETES_SERVICE_PORT")
        or "443"
    ).strip()
    if not host:
        raise PolicyReportForwardError("KUBERNETES_SERVICE_HOST is not set")
    if not host.startswith("[") and ":" in host:
        host = f"[{host}]"
    if not port.isdigit() or not 1 <= int(port) <= 65535:
        raise PolicyReportForwardError("KUBERNETES_SERVICE_PORT is invalid")
    return f"https://{host}:{port}"


def _load_service_account_token(token_file: Path) -> str:
    try:
        token = token_file.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeError):
        raise PolicyReportForwardError("cannot read Kubernetes service account token") from None
    if not token or any(character.isspace() for character in token):
        raise PolicyReportForwardError("Kubernetes service account token is invalid")
    return token


def _load_ssl_context(ca_file: Path) -> ssl.SSLContext:
    if not ca_file.is_file():
        raise PolicyReportForwardError("Kubernetes service account CA bundle is missing")
    try:
        return ssl.create_default_context(cafile=str(ca_file))
    except (OSError, ssl.SSLError):
        raise PolicyReportForwardError("Kubernetes service account CA bundle is invalid") from None


def list_cluster_policy_reports(
    namespace: str,
    *,
    api_url: str | None = None,
    token_file: Path = SERVICE_ACCOUNT_DIR / "token",
    ca_file: Path = SERVICE_ACCOUNT_DIR / "ca.crt",
    timeout: float = 30.0,
    opener: Any = None,
    ssl_context: ssl.SSLContext | None = None,
) -> list[Any]:
    """List namespace PolicyReports through the in-cluster Kubernetes API."""
    validated_namespace = _required_match(
        namespace,
        _DNS_LABEL_RE,
        field="namespace",
        limit=63,
    )
    base = (api_url if api_url is not None else _kubernetes_api_url()).rstrip("/")
    if not base.startswith("https://"):
        raise PolicyReportForwardError("Kubernetes API URL must use https")
    token = _load_service_account_token(token_file)
    context = ssl_context if ssl_context is not None else _load_ssl_context(ca_file)
    url = (
        f"{base}/apis/wgpolicyk8s.io/v1alpha2/namespaces/"
        f"{quote(validated_namespace, safe='')}/policyreports"
    )
    open_url = urllib.request.urlopen if opener is None else opener
    items: list[Any] = []
    continuation: str | None = None
    total_bytes = 0

    for _ in range(MAX_KUBERNETES_LIST_PAGES):
        query = "limit=500"
        if continuation:
            query += f"&continue={quote(continuation, safe='')}"
        request = urllib.request.Request(
            f"{url}?{query}",
            method="GET",
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/json",
                "User-Agent": "aida-policy-report-forwarder/1.0",
            },
        )
        remaining = MAX_KUBERNETES_LIST_BYTES - total_bytes
        try:
            with open_url(request, timeout=timeout, context=context) as response:
                raw = response.read(remaining + 1)
        except urllib.error.HTTPError as exc:
            raise PolicyReportForwardError(f"Kubernetes API returned HTTP {exc.code}") from None
        except (urllib.error.URLError, OSError) as exc:
            reason = getattr(exc, "reason", exc)
            raise PolicyReportForwardError(
                f"cannot reach Kubernetes API: {sanitize_text(str(reason), limit=200)}"
            ) from None
        total_bytes += len(raw)
        if total_bytes > MAX_KUBERNETES_LIST_BYTES:
            raise PolicyReportForwardError("Kubernetes API response is too large")
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise PolicyReportForwardError("Kubernetes API returned invalid JSON") from None
        if not isinstance(parsed, Mapping):
            raise PolicyReportForwardError("Kubernetes API returned an unexpected response")
        if parsed.get("kind") not in {"PolicyReportList", "List"}:
            raise PolicyReportForwardError("Kubernetes API returned an unexpected list kind")
        page_items = parsed.get("items", [])
        if not isinstance(page_items, list):
            raise PolicyReportForwardError("Kubernetes API returned an invalid item list")
        items.extend(page_items)
        if len(items) > MAX_KUBERNETES_LIST_ITEMS:
            raise PolicyReportForwardError("Kubernetes API returned too many PolicyReports")
        metadata = parsed.get("metadata")
        raw_continue = metadata.get("continue") if isinstance(metadata, Mapping) else None
        if not isinstance(raw_continue, str) or not raw_continue:
            return items
        continuation = raw_continue
    raise PolicyReportForwardError("Kubernetes API returned too many pages")


def _load_input(source: str) -> Any:
    if source == "-":
        return json.load(sys.stdin)
    return json.loads(Path(source).read_text(encoding="utf-8"))


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "inputs",
        nargs="*",
        default=None,
        help="JSON files (PolicyReport, ClusterPolicyReport, or List); default stdin",
    )
    parser.add_argument(
        "--api-url",
        default=os.environ.get("AIDA_API_URL", "http://127.0.0.1:8080"),
        help="security service base URL",
    )
    parser.add_argument("--tenant", default=os.environ.get("AIDA_TENANT", ""))
    parser.add_argument("--token", default=os.environ.get("AIDA_API_TOKEN", ""))
    parser.add_argument(
        "--namespace",
        action="append",
        default=None,
        help="limit forwarding to this namespace (may be repeated; one namespace in cluster mode)",
    )
    parser.add_argument("--timeout", type=float, default=30.0)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument(
        "--from-cluster",
        action="store_true",
        help="list PolicyReports through the Kubernetes API using the projected ServiceAccount",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="fail without forwarding when any report is malformed or excluded",
    )
    return parser


def _cluster_namespace(args: argparse.Namespace, parser: argparse.ArgumentParser) -> str:
    if args.inputs:
        parser.error("positional inputs cannot be combined with --from-cluster")
    if args.namespace:
        if len(args.namespace) != 1:
            parser.error("--from-cluster accepts exactly one --namespace")
        return str(args.namespace[0])
    configured = os.environ.get("AIDA_NAMESPACE", "").strip()
    if configured:
        return configured
    try:
        return (SERVICE_ACCOUNT_DIR / "namespace").read_text(encoding="utf-8").strip()
    except (OSError, UnicodeError):
        return ""


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if not args.tenant:
        parser.error("--tenant or AIDA_TENANT is required")
    if not args.dry_run and not args.token:
        parser.error("--token or AIDA_API_TOKEN is required unless --dry-run is set")

    cluster_namespace: str | None = None
    if args.from_cluster:
        cluster_namespace = _cluster_namespace(args, parser)
        if not cluster_namespace:
            print(
                "Failed to read policy reports: namespace is required "
                "(--namespace, AIDA_NAMESPACE, or the ServiceAccount namespace file)",
                file=sys.stderr,
            )
            return 1
        try:
            cluster_namespace = _required_match(
                cluster_namespace,
                _DNS_LABEL_RE,
                field="namespace",
                limit=63,
            )
        except PolicyReportFormatError as exc:
            print(f"Failed to parse policy reports: {exc}", file=sys.stderr)
            return 1
        namespaces = frozenset({cluster_namespace})
    else:
        namespaces = frozenset(args.namespace) if args.namespace else None

    reports: list[dict[str, Any]] = []
    skipped: list[str] = []
    try:
        if cluster_namespace is not None:
            cluster_items = list_cluster_policy_reports(cluster_namespace, timeout=args.timeout)
            reports, skipped = normalize_documents(
                {"kind": "List", "items": cluster_items},
                namespaces=namespaces,
            )
        else:
            for source in args.inputs or ["-"]:
                payload = _load_input(source)
                source_reports, source_skipped = normalize_documents(payload, namespaces=namespaces)
                reports.extend(source_reports)
                skipped.extend(source_skipped)
    except PolicyReportForwardError as exc:
        print(f"Failed to read policy reports: {exc}", file=sys.stderr)
        return 1
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        print(f"Failed to read policy reports: {exc}", file=sys.stderr)
        return 1
    except PolicyReportFormatError as exc:
        print(f"Failed to parse policy reports: {exc}", file=sys.stderr)
        return 1

    summary: dict[str, Any] = {
        "dry_run": bool(args.dry_run),
        "loaded": len(reports),
        "forwarded": 0,
        "created": 0,
        "updated": 0,
        "unchanged": 0,
        "skipped": len(skipped),
    }
    if args.strict and skipped:
        for reason in skipped:
            print(f"skipped {reason}", file=sys.stderr)
        summary["failed"] = True
        print(json.dumps(summary, sort_keys=True))
        return 1
    if args.dry_run:
        print(json.dumps(summary, sort_keys=True))
        return 0
    if not reports:
        print(json.dumps(summary, sort_keys=True))
        return 0

    url = (
        f"{args.api_url.rstrip('/')}/api/v1/tenants/"
        f"{quote(args.tenant, safe='')}/policy-reports/ingest"
    )
    try:
        for batch in chunked(reports):
            result = post_batch(
                url=url,
                token=args.token,
                reports=batch,
                timeout=args.timeout,
            )
            summary["forwarded"] += int(result.get("received", len(batch)))
            for key in ("created", "updated", "unchanged"):
                summary[key] += int(result.get(key, 0))
    except (PolicyReportForwardError, TypeError, ValueError) as exc:
        print(f"Failed to forward policy reports: {exc}", file=sys.stderr)
        return 1

    for reason in skipped:
        print(f"skipped {reason}", file=sys.stderr)
    print(json.dumps(summary, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
