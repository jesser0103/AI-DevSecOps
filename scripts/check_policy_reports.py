"""Fail-closed promotion evidence gate for Kyverno PolicyReports.

The command is read-only. It reads PolicyReport JSON from files or stdin, or
lists PolicyReports through the in-cluster Kubernetes API with
``--from-cluster``. It never mutates a cluster or triggers an Argo CD sync.

A promotion passes only when every expected policy appears at least once, no
result is ``error``, and every ``fail`` or ``warn`` result is covered by an
unexpired exception with an owner, reason, ticket, and expiry date.

Exception file schema::

    {
      "exceptions": [
        {
          "kind": "PolicyReport",
          "namespace": "ai-devsecops-staging",
          "report": "aida-pod-example",
          "policy": "aida-pod-security-audit",
          "rule": "validation",
          "owner": "platform-security",
          "reason": "Tracked fixture risk acceptance",
          "ticket": "SEC-123",
          "expiry": "2027-01-31"
        }
      ]
    }

``kind`` defaults to ``PolicyReport``. ``namespace`` is omitted for
``ClusterPolicyReport`` exceptions. Expiry dates are inclusive in UTC.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

try:
    from scripts.forward_policy_reports import (
        SERVICE_ACCOUNT_DIR,
        PolicyReportFormatError,
        PolicyReportForwardError,
        iter_documents,
        list_cluster_policy_reports,
        normalize_report,
    )
except ModuleNotFoundError:
    from forward_policy_reports import (  # type: ignore[no-redef]
        SERVICE_ACCOUNT_DIR,
        PolicyReportFormatError,
        PolicyReportForwardError,
        iter_documents,
        list_cluster_policy_reports,
        normalize_report,
    )

RESULTS = ("pass", "fail", "warn", "error", "skip")
DEFAULT_EXPECTED_POLICIES = (
    "aida-image-provenance-audit",
    "aida-image-reference-audit",
    "aida-pod-security-audit",
    "aida-workload-baseline-audit",
)
MAX_SUMMARY_DETAILS = 50
_MAX_OWNER_LENGTH = 128
_MAX_REASON_LENGTH = 512
_MAX_TICKET_LENGTH = 128

_POLICY_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$")
_POLICY_RULE_RE = re.compile(r"^(?:[A-Za-z0-9][A-Za-z0-9._:/-]{0,127})?$")
_DNS_SUBDOMAIN_RE = re.compile(r"^[a-z0-9](?:[-a-z0-9.]*[a-z0-9])?$")
_DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[-a-z0-9]*[a-z0-9])?$")
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")
_ALLOWED_EXCEPTION_FIELDS = frozenset(
    {
        "kind",
        "namespace",
        "report",
        "policy",
        "rule",
        "owner",
        "reason",
        "ticket",
        "expiry",
    }
)


class PromotionGateError(ValueError):
    """Raised when gate configuration or exception input is invalid."""


@dataclass(frozen=True)
class PolicyReportException:
    """One explicit, time-bounded acceptance of a failing or warning result."""

    kind: str
    namespace: str | None
    report: str
    policy: str
    rule: str
    owner: str
    reason: str
    ticket: str
    expiry: date

    @property
    def key(self) -> tuple[str, str | None, str, str, str]:
        return (self.kind, self.namespace, self.report, self.policy, self.rule)

    def identity(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "namespace": self.namespace,
            "report": self.report,
            "policy": self.policy,
            "rule": self.rule,
        }


def _bounded_text(
    value: Any,
    *,
    field: str,
    limit: int,
    allow_empty: bool = False,
) -> str:
    if not isinstance(value, str):
        raise PromotionGateError(f"{field} must be a string")
    if _CONTROL_CHARS_RE.search(value):
        raise PromotionGateError(f"{field} contains control characters")
    cleaned = value.strip()
    if not cleaned and not allow_empty:
        raise PromotionGateError(f"{field} must not be empty")
    if len(cleaned) > limit:
        raise PromotionGateError(f"{field} exceeds {limit} characters")
    return cleaned


def _validated_match(
    value: Any,
    pattern: re.Pattern[str],
    *,
    field: str,
    limit: int,
    allow_empty: bool = False,
) -> str:
    cleaned = _bounded_text(value, field=field, limit=limit, allow_empty=allow_empty)
    if not pattern.match(cleaned):
        raise PromotionGateError(f"{field} is not valid")
    return cleaned


def _parse_exception(raw: Any, index: int) -> PolicyReportException:
    if not isinstance(raw, Mapping):
        raise PromotionGateError(f"exception[{index}] must be an object")
    unknown = sorted(set(raw) - _ALLOWED_EXCEPTION_FIELDS)
    if unknown:
        raise PromotionGateError(f"exception[{index}]: unknown field {unknown[0]!r}")
    kind_value = raw.get("kind", "PolicyReport")
    kind = _bounded_text(kind_value, field=f"exception[{index}].kind", limit=32)
    if kind not in {"PolicyReport", "ClusterPolicyReport"}:
        raise PromotionGateError(f"exception[{index}].kind is not supported")

    namespace: str | None
    if kind == "PolicyReport":
        namespace = _validated_match(
            raw.get("namespace"),
            _DNS_LABEL_RE,
            field=f"exception[{index}].namespace",
            limit=63,
        )
    else:
        raw_namespace = raw.get("namespace")
        if raw_namespace not in (None, ""):
            raise PromotionGateError(
                f"exception[{index}].namespace must be omitted for ClusterPolicyReport"
            )
        namespace = None

    report = _validated_match(
        raw.get("report"),
        _DNS_SUBDOMAIN_RE,
        field=f"exception[{index}].report",
        limit=253,
    )
    policy = _validated_match(
        raw.get("policy"),
        _POLICY_NAME_RE,
        field=f"exception[{index}].policy",
        limit=128,
    )
    if "rule" not in raw:
        raise PromotionGateError(f"exception[{index}].rule is required")
    rule = _validated_match(
        raw.get("rule"),
        _POLICY_RULE_RE,
        field=f"exception[{index}].rule",
        limit=128,
        allow_empty=True,
    )
    owner = _bounded_text(
        raw.get("owner"),
        field=f"exception[{index}].owner",
        limit=_MAX_OWNER_LENGTH,
    )
    reason = _bounded_text(
        raw.get("reason"),
        field=f"exception[{index}].reason",
        limit=_MAX_REASON_LENGTH,
    )
    ticket = _bounded_text(
        raw.get("ticket"),
        field=f"exception[{index}].ticket",
        limit=_MAX_TICKET_LENGTH,
    )
    expiry_text = _bounded_text(
        raw.get("expiry"),
        field=f"exception[{index}].expiry",
        limit=10,
    )
    if not _DATE_RE.match(expiry_text):
        raise PromotionGateError(f"exception[{index}].expiry must be YYYY-MM-DD")
    try:
        expiry = date.fromisoformat(expiry_text)
    except ValueError:
        raise PromotionGateError(f"exception[{index}].expiry is not a valid date") from None
    return PolicyReportException(
        kind=kind,
        namespace=namespace,
        report=report,
        policy=policy,
        rule=rule,
        owner=owner,
        reason=reason,
        ticket=ticket,
        expiry=expiry,
    )


def load_exceptions(source: str | None) -> list[PolicyReportException]:
    """Load and validate an optional JSON exception file."""
    if source is None:
        return []
    try:
        raw = json.loads(Path(source).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PromotionGateError(f"cannot read exceptions file: {type(exc).__name__}") from None
    if not isinstance(raw, Mapping):
        raise PromotionGateError("exceptions file must be a JSON object")
    unknown = sorted(set(raw) - {"exceptions"})
    if unknown:
        raise PromotionGateError(f"exceptions file has unknown field {unknown[0]!r}")
    entries = raw.get("exceptions")
    if not isinstance(entries, list):
        raise PromotionGateError("exceptions must be a list")
    exceptions: list[PolicyReportException] = []
    seen: set[tuple[str, str | None, str, str, str]] = set()
    for index, entry in enumerate(entries):
        parsed = _parse_exception(entry, index)
        if parsed.key in seen:
            raise PromotionGateError(f"exception[{index}] duplicates another exception")
        seen.add(parsed.key)
        exceptions.append(parsed)
    return exceptions


def _validate_expected_policies(values: Sequence[str] | None) -> list[str]:
    raw_values = values if values is not None else list(DEFAULT_EXPECTED_POLICIES)
    expected: list[str] = []
    for index, value in enumerate(raw_values):
        policy = _validated_match(
            value,
            _POLICY_NAME_RE,
            field=f"expected-policy[{index}]",
            limit=128,
        )
        if policy not in expected:
            expected.append(policy)
    return expected


def _validate_namespace(value: str, *, field: str) -> str:
    return _validated_match(value, _DNS_LABEL_RE, field=field, limit=63)


def normalize_gate_documents(
    payload: Any,
    *,
    namespaces: frozenset[str] | None = None,
    seen: set[tuple[str, str | None, str]] | None = None,
) -> tuple[list[dict[str, Any]], list[str], int]:
    """Normalize reports, returning invalid documents and filtered count."""
    reports: list[dict[str, Any]] = []
    invalid: list[str] = []
    filtered = 0
    seen_reports = seen if seen is not None else set()
    for index, document in enumerate(iter_documents(payload)):
        try:
            report = normalize_report(document)
        except PolicyReportFormatError as exc:
            invalid.append(f"document[{index}]: {exc}")
            continue
        if namespaces is not None and (
            report["kind"] == "ClusterPolicyReport" or report["namespace"] not in namespaces
        ):
            filtered += 1
            continue
        report_key = (report["kind"], report["namespace"], report["name"])
        if report_key in seen_reports:
            invalid.append(f"document[{index}]: duplicate report key")
            continue
        seen_reports.add(report_key)
        reports.append(report)
    return reports, invalid, filtered


def _iso_timestamp(now: datetime) -> str:
    return now.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _result_identity(report: Mapping[str, Any], result: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "kind": report["kind"],
        "namespace": report["namespace"],
        "report": report["name"],
        "policy": result["policy"],
        "rule": result["rule"],
        "result": result["result"],
        "severity": result["severity"],
    }


def _base_summary(expected_policies: Sequence[str], now: datetime) -> dict[str, Any]:
    return {
        "ok": False,
        "decision": "fail",
        "evaluated_at": _iso_timestamp(now),
        "reports": 0,
        "filtered_reports": 0,
        "results": {key: 0 for key in RESULTS},
        "expected_policies": list(expected_policies),
        "missing_policies": [],
        "accepted_exceptions": [],
        "accepted_exceptions_total": 0,
        "unaccepted_results": [],
        "unaccepted_results_total": 0,
        "error_results": [],
        "error_results_total": 0,
        "unused_exceptions": [],
        "expired_exceptions": [],
        "invalid_reports": [],
        "invalid_reports_total": 0,
        "blocking_reasons": [],
    }


def evaluate_reports(
    reports: Sequence[Mapping[str, Any]],
    *,
    expected_policies: Sequence[str],
    exceptions: Sequence[PolicyReportException] = (),
    invalid_reports: Sequence[str] = (),
    filtered_reports: int = 0,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Evaluate normalized reports and produce a bounded machine-readable summary."""
    current = datetime.now(UTC) if now is None else now.astimezone(UTC)
    today = current.date()
    expected = list(expected_policies)
    summary = _base_summary(expected, current)
    summary["reports"] = len(reports)
    summary["filtered_reports"] = filtered_reports

    observed: set[str] = set()
    result_counts: dict[str, int] = summary["results"]
    active_exceptions = {item.key: item for item in exceptions if item.expiry >= today}
    expired_exceptions = [item for item in exceptions if item.expiry < today]
    used_exception_keys: set[tuple[str, str | None, str, str, str]] = set()
    accepted: list[dict[str, Any]] = []
    unaccepted: list[dict[str, Any]] = []
    error_results: list[dict[str, Any]] = []

    for report in reports:
        for result in report["results"]:
            outcome = result["result"]
            result_counts[outcome] += 1
            observed.add(result["policy"])
            if outcome == "error":
                error_results.append(_result_identity(report, result))
                continue
            if outcome not in {"fail", "warn"}:
                continue
            exception_key = (
                report["kind"],
                report["namespace"],
                report["name"],
                result["policy"],
                result["rule"],
            )
            exception = active_exceptions.get(exception_key)
            if exception is None:
                unaccepted.append(_result_identity(report, result))
                continue
            used_exception_keys.add(exception_key)
            accepted.append(
                {
                    **_result_identity(report, result),
                    "owner": exception.owner,
                    "reason": exception.reason,
                    "ticket": exception.ticket,
                    "expiry": exception.expiry.isoformat(),
                }
            )

    missing = [policy for policy in expected if policy not in observed]
    unused = [
        item for item in exceptions if item.expiry >= today and item.key not in used_exception_keys
    ]
    blocking: list[str] = []
    if invalid_reports:
        blocking.append(f"{len(invalid_reports)} report document(s) were invalid or duplicated")
    if missing:
        blocking.append(f"missing expected policies: {', '.join(missing)}")
    if error_results:
        blocking.append(f"{len(error_results)} policy result(s) returned error")
    if unaccepted:
        blocking.append(f"{len(unaccepted)} fail/warn result(s) were not validly accepted")

    summary.update(
        {
            "ok": not blocking,
            "decision": "pass" if not blocking else "fail",
            "missing_policies": missing,
            "accepted_exceptions": accepted[:MAX_SUMMARY_DETAILS],
            "accepted_exceptions_total": len(accepted),
            "unaccepted_results": unaccepted[:MAX_SUMMARY_DETAILS],
            "unaccepted_results_total": len(unaccepted),
            "error_results": error_results[:MAX_SUMMARY_DETAILS],
            "error_results_total": len(error_results),
            "unused_exceptions": [item.identity() for item in unused[:MAX_SUMMARY_DETAILS]],
            "expired_exceptions": [
                {**item.identity(), "expiry": item.expiry.isoformat()}
                for item in expired_exceptions[:MAX_SUMMARY_DETAILS]
            ],
            "invalid_reports": list(invalid_reports[:MAX_SUMMARY_DETAILS]),
            "invalid_reports_total": len(invalid_reports),
            "blocking_reasons": blocking,
        }
    )
    return summary


def _load_json_source(source: str) -> Any:
    if source == "-":
        return json.load(sys.stdin)
    return json.loads(Path(source).read_text(encoding="utf-8"))


def _cluster_namespace(args: argparse.Namespace, parser: argparse.ArgumentParser) -> str:
    if args.inputs:
        parser.error("positional inputs cannot be combined with --from-cluster")
    if args.namespace:
        if len(args.namespace) != 1:
            parser.error("--from-cluster accepts exactly one --namespace")
        namespace = str(args.namespace[0])
    else:
        namespace = os.environ.get("AIDA_NAMESPACE", "").strip()
        if not namespace:
            try:
                namespace = (SERVICE_ACCOUNT_DIR / "namespace").read_text(encoding="utf-8").strip()
            except (OSError, UnicodeError):
                namespace = ""
    if not namespace:
        parser.error(
            "--from-cluster requires --namespace, AIDA_NAMESPACE, "
            "or the ServiceAccount namespace file"
        )
    try:
        return _validate_namespace(namespace, field="namespace")
    except PromotionGateError as exc:
        parser.error(str(exc))
        raise AssertionError("unreachable") from exc


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Read-only, fail-closed promotion gate for Kyverno PolicyReports. "
            "Never mutates the cluster or triggers an Argo CD sync."
        )
    )
    parser.add_argument(
        "inputs",
        nargs="*",
        default=None,
        help="PolicyReport JSON files (PolicyReport, ClusterPolicyReport, or List); default stdin",
    )
    parser.add_argument(
        "--from-cluster",
        action="store_true",
        help="list PolicyReports through the in-cluster Kubernetes API",
    )
    parser.add_argument(
        "--namespace",
        action="append",
        default=None,
        help="only consider PolicyReports in this namespace (repeatable outside cluster mode)",
    )
    parser.add_argument(
        "--expected-policy",
        action="append",
        default=None,
        help=(
            "policy name that must appear in at least one result (repeatable; "
            f"default: {', '.join(DEFAULT_EXPECTED_POLICIES)})"
        ),
    )
    parser.add_argument(
        "--exceptions",
        default=None,
        help="JSON file of time-bounded fail/warn exceptions",
    )
    parser.add_argument("--timeout", type=float, default=30.0)
    return parser


def _emit(summary: dict[str, Any]) -> None:
    print(json.dumps(summary, sort_keys=True))
    if not summary["ok"]:
        for reason in summary["blocking_reasons"]:
            print(f"promotion gate failed: {reason}", file=sys.stderr)


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.timeout <= 0:
        parser.error("--timeout must be positive")

    try:
        expected = _validate_expected_policies(args.expected_policy)
    except PromotionGateError as exc:
        parser.error(str(exc))
        raise AssertionError("unreachable") from exc
    cluster_namespace: str | None = None
    namespaces: frozenset[str] | None = None
    try:
        if args.from_cluster:
            cluster_namespace = _cluster_namespace(args, parser)
            namespaces = frozenset({cluster_namespace})
        elif args.namespace:
            namespaces = frozenset(
                _validate_namespace(str(value), field="namespace") for value in args.namespace
            )
    except PromotionGateError as exc:
        parser.error(str(exc))
        raise AssertionError("unreachable") from exc

    try:
        exceptions = load_exceptions(args.exceptions)
    except PromotionGateError as exc:
        summary = _base_summary(expected, datetime.now(UTC))
        summary["blocking_reasons"] = [f"invalid exceptions: {exc}"]
        _emit(summary)
        return 1

    reports: list[dict[str, Any]] = []
    invalid: list[str] = []
    filtered = 0
    try:
        if cluster_namespace is not None:
            cluster_items = list_cluster_policy_reports(
                cluster_namespace,
                timeout=args.timeout,
            )
            reports, invalid, filtered = normalize_gate_documents(
                {"kind": "List", "items": cluster_items},
                namespaces=namespaces,
            )
        else:
            seen_reports: set[tuple[str, str | None, str]] = set()
            for source in args.inputs or ["-"]:
                payload = _load_json_source(source)
                source_reports, source_invalid, source_filtered = normalize_gate_documents(
                    payload,
                    namespaces=namespaces,
                    seen=seen_reports,
                )
                reports.extend(source_reports)
                invalid.extend(source_invalid)
                filtered += source_filtered
    except (PolicyReportFormatError, PolicyReportForwardError) as exc:
        summary = _base_summary(expected, datetime.now(UTC))
        summary["blocking_reasons"] = [f"cannot read policy reports: {exc}"]
        _emit(summary)
        return 1
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        summary = _base_summary(expected, datetime.now(UTC))
        summary["blocking_reasons"] = [f"cannot read policy reports: {type(exc).__name__}"]
        _emit(summary)
        return 1

    summary = evaluate_reports(
        reports,
        expected_policies=expected,
        exceptions=exceptions,
        invalid_reports=invalid,
        filtered_reports=filtered,
    )
    _emit(summary)
    return 0 if summary["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
