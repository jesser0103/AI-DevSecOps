# Observability alerts and runbooks

Phase 6 work item 3 ships Prometheus-compatible alert rules, `promtool` rule
tests, and minimal scrape examples for the service metrics implemented in
Phase 4 and the controllers installed by the Phase 5 prerequisites. It does not
deploy a second monitoring stack. The local compose stack in
`docker/observability/` remains a workstation aid only.

| Path | Purpose |
|---|---|
| `rules/aida-alerts.yaml` | Canonical plain Prometheus rule file (all 31 alerts) |
| `tests/aida-alerts.test.yaml` | `promtool test rules` cases: firing on synthetic bad input and quiet on healthy input |
| `scrape/prometheus.yml` | Minimal scrape job examples for API, worker, and prerequisite controllers |
| `../../docs/phase6-operations.md` | SLI/threshold table, per-alert runbooks, rotation, rollback, and escalation guidance |

## Portability and installation

`rules/aida-alerts.yaml` uses only Prometheus rule syntax (`groups`, `rules`,
`expr`, `for`, labels, and annotations). It is the single rule source.

- **Plain Prometheus:** mount or copy the file where the server can read it and
  add it to `rule_files`. Edit the threshold numbers directly in the rule
  expressions (see the table below).
- **Prometheus Operator:** copy the `groups` entries into a
  `PrometheusRule.spec.groups` resource using the same API group expected by
  your operator (for example `monitoring.coreos.com/v1`). Do not keep a second
  hand-edited copy of the expressions; regenerate or copy from this file in a
  reviewed change and run the same `promtool test rules` cases against the
  extracted groups.
- **Scrape configuration:** merge the jobs from `scrape/prometheus.yml` into the
  existing Prometheus configuration, or translate them into `ServiceMonitor`s.
  Keep the job names `security-api` and `security-worker` if the rules are used
  unchanged because the expressions select on those job labels. Replace the
  `ai-devsecops-staging` service DNS names in the examples with the one target
  environment this Prometheus scrapes. The examples deliberately reference only
  cluster-internal Service DNS names; never add a public or NodePort target for
  metrics.
- **Alert delivery (both modes):** Prometheus must also point at the operator's
  Alertmanager through `alerting.alertmanagers` (for plain Prometheus, an
  `alerting:` block in the server config; for Prometheus Operator, the
  `Prometheus` resource's alerting configuration). Without that wiring, rules
  evaluate to firing in Prometheus but no alert is delivered. Route `critical`
  and `warning` notifications to owned receivers and keep receiver credentials
  outside Git. The shipped scrape example intentionally has no Alertmanager
  block so it does not hard-code one operator's receiver topology.

The 31 alerts cover:

- API: scrape unavailability, metrics database-refresh errors, 5xx ratio, and
  p95 latency.
- Worker: scrape unavailability, queue depth, queue growth, oldest queued job
  age, stale-lock recovery, and repeated terminal scan failures.
- Evidence: failed evidence verification and artifact digest mismatches.
- Kyverno: enforced (`Deny`) validating/image policy `fail`/`error` results and
  unexpected admission denials in `ai-devsecops-*` namespaces.
- Argo CD: `OutOfSync` duration, failed non-dry-run syncs, `Degraded`/`Unknown`
  health, and unexpected auto-sync on `aida-production` or
  `aida-policies-enforce`.
- PostgreSQL dev/staging backups: failed backup Job, stale/missing successful
  backup, and backup PVC usage.
- Offsite encrypted copies (opt-in dev/staging): failed copy Job and
  stale/missing verified offsite copy.
- Scratch restore drills (opt-in dev/staging): failed drill Job and stale/missing
  weekly verified restore.
- Artifact retention (opt-in dev/staging, dry-run by default): failed retention
  Job, stale/missing retention pass, and recorded failed pass/blob deletions
  from API retention gauges.
- PolicyReport forwarder: failed Job and stale forwarding.
- Ingress: TLS certificate expiry within 14 days where ingress-nginx exposes
  `nginx_ingress_controller_ssl_expire_time_seconds`.

Every alert has an operator runbook linked from its `runbook` label and static
`runbook_url` annotation. The `runbook_url` values point to the anchor
`docs/phase6-operations.md#runbook-<runbook>`; adjust the repository URL only if
the repository is mirrored, and run `scripts/validate_manifests.py` to check the
mapping and anchors after any change.

## SLIs and operator-tunable thresholds

The values below are **starting thresholds and routing hints, not production
SLOs**. They are embedded in the PromQL expressions because plain Prometheus has
no rule variables. Tune them only through a reviewed change to
`rules/aida-alerts.yaml`, then update the matching synthetic input/evaluation
times in `tests/aida-alerts.test.yaml` and run `promtool test rules` plus
`pytest tests/test_observability_rules.py tests/test_validate_manifests.py`.
Keep the runbook meaning consistent if a threshold changes materially (for
example, a backup schedule change also changes the stale window).

| SLI | Measurement | Starting threshold | Alert | Runbook |
|---|---|---|---|---|
| API availability | `up{job="security-api"} == 0` | any failed scrape for `2m` | `AidaApiUnavailable` | `api-unavailable` |
| API metrics refresh health | `increase(security_metrics_scrape_errors_total{job="security-api"}[10m])` | `> 0` for `5m` | `AidaApiMetricsRefreshErrors` | `api-metrics-refresh-errors` |
| API 5xx error ratio | 5xx request rate ÷ all request rate over `5m` | `> 5%` for `5m` | `AidaApiHigh5xxRatio` | `api-high-5xx-ratio` |
| API latency | p95 of `security_http_request_duration_seconds_bucket` over `5m` | `> 0.5s` for `10m` | `AidaApiHighLatency` | `api-high-latency` |
| Worker availability | `up{job="security-worker"} == 0` | any failed scrape for `2m` | `AidaWorkerUnavailable` | `worker-unavailable` |
| Scan queue depth | `security_scan_queue_jobs{job="security-api",status="queued"}` | `> 100` for `10m` | `AidaScanQueueDepthHigh` | `scan-queue-depth-high` |
| Scan queue growth | `deriv(...[15m])` | `> 0.1` jobs/s for `10m` | `AidaScanQueueGrowing` | `scan-queue-growing` |
| Scan queue age | `security_scan_queue_oldest_seconds{job="security-api"}` | `> 30m` (1800s) for `5m` | `AidaScanQueueOldestJobHigh` | `scan-queue-oldest-job-high` |
| Stale locks | `increase(security_stale_jobs_recovered_total[15m])` | `> 0` immediately | `AidaStaleJobsRecovered` | `stale-jobs-recovered` |
| Repeated scan failures | `increase(security_scan_attempts_total{outcome="failed"}[30m])` | `> 2` immediately | `AidaRepeatedScanFailures` | `repeated-scan-failures` |
| Evidence verification | `increase(security_evidence_verifications_total{valid="false"}[15m])` | `> 0` immediately | `AidaEvidenceVerificationFailures` | `evidence-verification-failures` |
| Artifact integrity | `increase(security_artifact_digest_mismatches_total[15m])` | `> 0` immediately | `AidaArtifactDigestMismatches` | `artifact-digest-mismatches` |
| Kyverno enforcement | enforced (`Deny`) validating/image policy results `fail` or `error` over `15m` | `> 0` immediately | `AidaKyvernoEnforcedPolicyFailure` | `kyverno-enforced-policy-failure` |
| Kyverno admission denials | denied admission requests in `ai-devsecops-*` over `15m` | `> 0` immediately | `AidaKyvernoUnexpectedAdmissionDenial` | `kyverno-unexpected-admission-denial` |
| Argo CD drift | `argocd_app_info{sync_status="OutOfSync"}` | `15m` | `AidaArgoAppOutOfSync` | `argo-app-out-of-sync` |
| Argo CD sync result | `increase(argocd_app_sync_total{phase=~"Failed|Error",dry_run!="true"}[15m])` | `> 0` immediately | `AidaArgoSyncFailed` | `argo-sync-failed` |
| Argo CD health | `argocd_app_info{health_status=~"Degraded|Unknown"}` | `10m` | `AidaArgoAppDegradedOrUnknown` | `argo-app-degraded-or-unknown` |
| Argo CD production safety | `argocd_app_info{name=~"aida-production|aida-policies-enforce",autosync_enabled="true"}` | immediate | `AidaArgoProductionAutoSyncUnexpected` | `argo-production-autosync-unexpected` |
| PostgreSQL backup Job | failed `aida-postgres-backup-*` Job started after `lastSuccessfulTime` | immediate | `AidaPostgresBackupJobFailed` | `postgres-backup-job-failed` |
| PostgreSQL backup age | `time() - lastSuccessfulTime` (or creation time if none) | `> 27h` (daily schedule + 3h grace) for `5m` | `AidaPostgresBackupStale` | `postgres-backup-stale` |
| Backup PVC capacity | `kubelet_volume_stats_used_bytes / capacity_bytes` | `> 85%` for `15m` | `AidaPostgresBackupPvcUsageHigh` | `postgres-backup-pvc-usage-high` |
| Offsite backup Job | failed `aida-offsite-backup-*` Job started after `lastSuccessfulTime` | immediate | `AidaOffsiteBackupJobFailed` | `offsite-backup-job-failed` |
| Offsite backup freshness | `time() - lastSuccessfulTime` (or creation time if none) | `> 27h` (daily 03:47 UTC schedule + 3h grace) for `5m` | `AidaOffsiteBackupStale` | `offsite-backup-stale` |
| Restore drill Job | failed `aida-restore-drill-*` Job started after `lastSuccessfulTime` | immediate | `AidaRestoreDrillJobFailed` | `restore-drill-job-failed` |
| Restore drill freshness | `time() - lastSuccessfulTime` (or creation time if none) | `> 8d` (weekly Sunday 04:43 UTC schedule + 24h grace) for `5m` | `AidaRestoreDrillStale` | `restore-drill-stale` |
| Artifact retention Job | failed `aida-artifact-retention-*` Job started after `lastSuccessfulTime` | immediate | `AidaArtifactRetentionJobFailed` | `artifact-retention-job-failed` |
| Artifact retention freshness | `time() - lastSuccessfulTime` (or creation time if none) | `> 27h` (daily 05:23 UTC schedule + 3h grace) for `5m` | `AidaArtifactRetentionStale` | `artifact-retention-stale` |
| Artifact retention outcome | `security_artifact_retention_last_run_failed` or `security_artifact_retention_last_failed_deletions` | `== 1` or `> 0` for `5m` | `AidaArtifactRetentionRunFailed` | `artifact-retention-run-failed` |
| Forwarder Job | failed `aida-policy-report-forwarder-*` Job started after `lastSuccessfulTime` | immediate | `AidaPolicyReportForwarderJobFailed` | `policy-report-forwarder-job-failed` |
| Forwarder freshness | `time() - lastSuccessfulTime` (or creation time if none) | `> 20m` (four missed 5m schedules) for `5m` | `AidaPolicyReportForwarderStale` | `policy-report-forwarder-stale` |
| Ingress TLS expiry | `nginx_ingress_controller_ssl_expire_time_seconds - time()` | `< 14d` for `10m`, only where metric exists | `AidaIngressTlsCertificateExpiring` | `ingress-tls-certificate-expiring` |

Notes on the measurements:

- Queue gauges and `security_http_*` metrics are exported by the API `/metrics`
  endpoint (`job="security-api"`). Worker scrape (`job="security-worker"`)
  supplies worker counters and `up`; worker process gauges are not used as
  queue truth. `security_metrics_scrape_errors_total` increments when the API
  cannot refresh database-backed gauges even though `/metrics` still returns
  HTTP 200, so `up == 1` alone does not prove queue metrics are fresh.
- The backup and forwarder rules intentionally use kube-state-metrics Job
  `condition="true"` failure plus CronJob `lastSuccessfulTime` rather than
  just "a Job exists": a failed Job older than the last success is resolved by a
  later success; intermediate pod retries (`kube_job_status_failed`) do not
  fire. If no success has ever been recorded, the CronJob creation time is
  used as the baseline.
- PVC capacity/usage metrics come from kubelet (`kubelet_volume_stats_*`), not
  kube-state-metrics. Ensure node/kubelet scraping is enabled if the PVC usage
  alert is required. It is scoped to `ai-devsecops-dev` and
  `ai-devsecops-staging`; production uses provider-managed backups and storage.
- The ingress TLS rule is conditional by design: if the ingress controller does
  not expose `nginx_ingress_controller_ssl_expire_time_seconds`, the rule
  produces no samples and stays silent instead of failing.
- The offsite-backup, restore-drill, and artifact-retention components are
  opt-in for `ai-devsecops-dev` and `ai-devsecops-staging` only. Their Job and
  freshness rules are keyed on `kube_cronjob_*`/`kube_job_*` series, so when a
  component is not installed (the default) the series are absent and those
  alerts stay silent. Production uses provider-managed backups, restore
  tooling, and storage retention and rejects these components.
- The retention outcome alert reads API `/metrics` gauges refreshed from the
  latest `retention_runs` record (`security_artifact_retention_last_run_failed`
  and `security_artifact_retention_last_failed_deletions`). Both gauges are `0`
  when no retention pass exists, so the default dry-run-disabled deployment
  stays quiet. A dry-run pass succeeds with zero failed deletions; a live pass
  with failed blob deletions records a failed outcome while keeping the
  affected rows for retry.

## Metrics token and worker privacy

The API `/metrics` endpoint stays private and uses the existing
`SECURITY_SERVICE_METRICS_TOKEN` bearer flow:

- In Kubernetes the token comes from Secret `aida-service-secrets` key
  `SECURITY_SERVICE_METRICS_TOKEN` (bootstrap-generated in dev/staging;
  External Secrets maps remote key `ai-devsecops/production/metrics-token` in
  production). The API pod reads it as environment configuration at start.
- Prometheus reads the same token from a read-only mounted file configured with
  `authorization.credentials_file: /etc/prometheus/secrets/security-service-metrics-token`.
  Never use inline `credentials`, `bearer_token`, Basic auth, or URL userinfo
  in Git, and never log the Authorization header or token value. The file must
  be mounted from the secret store without printing its contents.
- The API scrape target should remain the in-cluster Service
  (`aida-api.<namespace>.svc.cluster.local:80`); the existing
  `aida-api-ingress` NetworkPolicy admits only `ingress-nginx`, same-namespace
  forwarder pods, and namespace `monitoring` on pod port `8080`.
- The worker scrape job deliberately has no authentication and no TLS because
  the worker metrics server supports neither. Privacy is enforced by
  `aida-worker-ingress`, which admits TCP `9101` on worker pods only from the
  `monitoring` namespace. Do not add an Ingress, NodePort, LoadBalancer, or
  wider NetworkPolicy for the worker metrics port, and do not scrape it from
  outside that namespace.
- Token rotation, evidence of failed/forbidden scrapes, and troubleshooting are
  in
  [`phase6-operations.md`](../docs/phase6-operations.md#observability-alert-operations-and-token-rotation).

## Validation

From the repository root with `promtool` available (CI installs pinned
Prometheus v3.1.0):

```bash
promtool check rules deploy/observability/rules/aida-alerts.yaml
promtool test rules deploy/observability/tests/aida-alerts.test.yaml
python scripts/validate_manifests.py
pytest -q tests/test_observability_rules.py tests/test_validate_manifests.py
```

`scripts/validate_manifests.py` validates the rule catalogue, runbook links and
anchors, token/secret hygiene in rule output and scrape examples, and the
worker telemetry privacy contract. `.github/workflows/ci.yml` runs the same
`promtool` check/test steps in the `manifests` job. CI and the validator do not
contact Alertmanager or a cluster; the live delivery drill is recorded in
[`phase6-acceptance.md`](../docs/phase6-acceptance.md).
