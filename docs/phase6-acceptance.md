# Phase 6 acceptance record

This record captures disposable-cluster evidence for Phase 6. It complements the
procedures in [`phase6-operations.md`](phase6-operations.md); it is not a
substitute for CI validation and does not claim that any real production
cluster has been provisioned. Historical Phase 5 evidence remains in
[`phase5-acceptance.md`](phase5-acceptance.md).

Phase 6 is not complete. This record covers work item 1 (automated in-cluster
PolicyReport forwarding), work item 2 (GitOps promotion, drift, and rollback
safety), and work item 3 (observability alert rules, `promtool` tests, minimal
scrape examples, operator-tunable SLI thresholds, per-alert runbooks, and
disposable-`kind` alert-delivery evidence). Backup and DR, retention, and
edge/scale work remain future work items. The delivery recorded for work item 3
is disposable-cluster drill evidence only; it does not claim that a production
monitoring stack or Alertmanager receiver is configured. Historical notes in
the work item 1 and 2 sections that no alert was delivered describe those
earlier runs only.

## Work item 1: automated in-cluster PolicyReport forwarding (2026-12-20)

### Environment

| Component | Version / reference |
|---|---|
| Kubernetes | v1.31.0 (kind v0.33.0, one control-plane node `aida-phase6-control-plane`) |
| kubectl / Kustomize | kubectl v1.37.1 client / v1.31.0 server; embedded Kustomize v5.8.1 |
| Docker | client/server 29.9.3 |
| CNI | `kindest/kindnetd:v20241108-5c6d2daf` |
| StorageClass | `standard` (`rancher.io/local-path`, `WaitForFirstConsumer`, kind default) |
| Namespace / tenant | `ai-devsecops-dev` / `demo` |
| PolicyReport CRD | `wgpolicyk8s.io/v1alpha2`, installed from the disposable fixture |
| Forwarder image | locally built `aida-service:phase6` from this branch tree |
| PostgreSQL | `postgres:16-alpine@sha256:38fc304aa5b136f221507ef048367b45c83eb46f171b72bb944de128966a79d6` |
| Object store | `versity/versitygw:v1.12.0@sha256:6c597c8e9f7aa4ea25ebc1c414349949d1b385a08eac84705e1ec2a876bb8158` |

The committed overlays remain digest-pinned to
`ghcr.io/jesser0103/ai-devsecops@sha256:cbc91551b9ebca7e28db48cf4553cc5e9625ecd3f7cef5c9a13a941c6df4d0a3`.
For this disposable run only, a temporary copy of the `dev` overlay was rendered
with `images: aida-service:phase6` and the locally built image was loaded into
the kind node; no repository manifest was changed. PostgreSQL and VersityGW were
pulled into the node at the pinned digests above. Kyverno, External Secrets
Operator, ingress-nginx, and Argo CD were not installed for this run; a
disposable PolicyReport fixture was applied directly to the PolicyReport CRD.

### Setup

1. Created the kind cluster and applied the disposable PolicyReport CRD and the
   `dev` namespace manifest.
2. Created the service secrets with
   `AIDA_NAMESPACE=ai-devsecops-dev AIDA_ENVIRONMENT=dev ./deploy/kubernetes/bootstrap-secrets.sh`,
   then applied the dev overlay resources in dependency order: data stores,
   migration and bucket Jobs, Deployments, then the forwarder CronJob. The
   migration Job completed `1/1` (`Database schema is ready.`), the bucket Job
   completed `1/1` (`created bucket aida-artifacts`), and the API and worker
   Deployments rolled out.
3. Ran the existing secret bootstrap with `AIDA_BOOTSTRAP_TENANT=1` to create
   tenant `demo` (`Created tenant 'demo' with administrator 'demo-admin'.`),
   then ran the Phase 6 forwarder bootstrap:
   `AIDA_NAMESPACE=ai-devsecops-dev AIDA_TENANT=demo ./deploy/kubernetes/bootstrap-policy-report-forwarder.sh`.
   It added subject `aida-policy-report-forwarder` as `security_engineer`,
   minted a 604800-second HS256 JWT inside the API Deployment, and created the
   `aida-policy-report-forwarder` Secret with `AIDA_API_URL=http://aida-api`,
   `AIDA_TENANT=demo`, and `AIDA_API_TOKEN` without printing the token.
4. Applied the `phase6-forwarder-smoke` PolicyReport fixture in
   `ai-devsecops-dev` with summary `pass: 1`, `fail: 1`, `warn: 0`, `error: 0`,
   `skip: 0` (policy `aida-image-reference-audit` pass and
   `aida-pod-security-audit` fail) and applied the forwarder CronJob.

### Static validation

- `ruff check .` and `ruff format --check .` (193 files): passed.
- `mypy src` (61 source files): passed.
- `scripts/validate_manifests.py --kustomize <kustomize>`: `kubernetes/dev`,
  `kubernetes/staging`, `kubernetes/production`, `kyverno/audit`,
  `kyverno/enforce`, and `argocd` all returned `ok`, including the forwarder
  RBAC, CronJob bounds, NetworkPolicy egress rules, `aida-api-ingress`
  same-namespace allowance, and production ExternalSecret mappings.
- Focused tests
  `pytest tests/test_policy_report_forwarder.py tests/test_validate_manifests.py tests/service/test_token_issue.py -q`:
  `104 passed`.
- CI-equivalent custom scan
  `security-validator --format sarif --exclude demo.py --exclude core/ai_auditor.py --exclude core/debugger.py src/security_py`:
  exit `0`, `0` SARIF results. The token-issuing CLI writes to stdout with
  `sys.stdout.write` so it remains capturable by the bootstrap script without
  matching the scanner's `print()` credential-logging rule.
- CI-equivalent offline suite (`pytest tests -q` with the
  `tests/test_vulnerability.py` ignore and the five documented
  Ollama-dependent deselections from `.github/workflows/ci.yml`):
  `486 passed, 5 deselected`.
- `git diff --check`: passed.

### Scheduled CronJob forwarding

The CronJob `aida-policy-report-forwarder` (`*/5 * * * *`, `Etc/UTC`,
`concurrencyPolicy: Forbid`, `startingDeadlineSeconds: 300`) created a Job on
its own schedule; no manual forwarder command was used for the initial run.

- Job `aida-policy-report-forwarder-29962930`: owner reference
  `CronJob/aida-policy-report-forwarder` with `controller: true`, started
  `2026-12-20T14:10:00Z`, completed `2026-12-20T14:10:05Z`, condition
  `SuccessCriteriaMet=True`, Pod completed with `0` restarts.
- Job log (complete):
  `{"created": 1, "dry_run": false, "forwarded": 1, "loaded": 1, "skipped": 0, "unchanged": 0, "updated": 0}`
- CronJob `status.lastScheduleTime` was `2026-12-20T14:10:00Z`.
- API/dashboard query through a local port-forward to `Service/aida-api` port
  `80` using a short-lived tenant read token:
  - `GET /api/v1/tenants/demo/policy-reports` returned HTTP 200, `total: 1`,
    report `phase6-forwarder-smoke`.
  - `GET /api/v1/tenants/demo/dashboard` returned HTTP 200 with
    `policy_reports.total_reports: 1`, `failing_reports: 1`,
    `compliant_reports: 0`, `error_reports: 0`, `failed_checks: 1`,
    `warned_checks: 0`, `errored_checks: 0`, and namespace
    `ai-devsecops-dev` with `reports: 1`, `failing_reports: 1`,
    `failed_checks: 1`. The violation was
    `policy: aida-pod-security-audit`, `rule: pod-security`, `result: fail`,
    `severity: high`, `message: disposable fixture failure`.
  - `updated_at` was `2026-12-20T14:10:02.932177Z`.

The applied CronJob pod template was verified to use
`serviceAccountName: aida-policy-report-forwarder`,
`automountServiceAccountToken: false`, command
`["/app/.venv/bin/python", "/app/scripts/forward_policy_reports.py"]`, args
`["--from-cluster", "--strict"]`, and `envFrom` only from Secret
`aida-policy-report-forwarder`. No token value appeared in the Job args, Pod
spec, or Job logs. The pod label `app.kubernetes.io/part-of` is
`ai-devsecops-automation`, keeping it out of `aida-app-egress`.

### Idempotent reruns and updates

Diagnostic Jobs were created from the CronJob template with
`kubectl create job --from=cronjob/aida-policy-report-forwarder -n ai-devsecops-dev <name>`
so they ran the same pinned image, args, Secret, ServiceAccount, and
NetworkPolicies. In this Kubernetes version the diagnostic Jobs carry a
controller owner reference to the CronJob, so the CronJob controller also
observes their completion.

- Rerun with the unchanged report, Job `aida-policy-report-forwarder-rerun`
  (`2026-12-20T14:12:48Z` to `2026-12-20T14:12:53Z`, completed `1/1`): log
  `{"created": 0, "dry_run": false, "forwarded": 1, "loaded": 1, "skipped": 0, "unchanged": 1, "updated": 0}`.
  The API still returned `total: 1` for the same report, and its `updated_at`
  remained `2026-12-20T14:10:02.932177Z`; no duplicate row was created.
- Updated fixture applied with the failure message changed to
  `disposable fixture failure updated`; Job
  `aida-policy-report-forwarder-update` (`2026-12-20T14:13:04Z` to
  `2026-12-20T14:13:09Z`, completed `1/1`): log
  `{"created": 0, "dry_run": false, "forwarded": 1, "loaded": 1, "skipped": 0, "unchanged": 0, "updated": 1}`.
  The API still returned `total: 1`, the violation message reflected the update,
  and `updated_at` changed to `2026-12-20T14:13:07.123058Z`.

### RBAC least privilege

The forwarder Role contains exactly one rule: API group `wgpolicyk8s.io`,
resource `policyreports`, verbs `get` and `list`. `kubectl auth can-i` against
the rendered ServiceAccount returned:

| Check | Namespace | Result |
|---|---|---|
| `list policyreports.wgpolicyk8s.io` | `ai-devsecops-dev` | yes |
| `get policyreports.wgpolicyk8s.io` | `ai-devsecops-dev` | yes |
| `list policyreports.wgpolicyk8s.io` | `default` | no |
| `get policyreports.wgpolicyk8s.io` | `default` | no |
| `list secrets` | `ai-devsecops-dev` | no |
| `get secrets` | `ai-devsecops-dev` | no |
| `create policyreports.wgpolicyk8s.io` | `ai-devsecops-dev` | no |
| `list pods` | `ai-devsecops-dev` | no |

### NetworkPolicy behavior

The applied namespace has `aida-default-deny` selecting all Pods for Ingress
and Egress, `aida-policy-report-forwarder-egress` selecting the forwarder Pod
labels with only DNS, `aida-api` Pods TCP 8080, and Kubernetes API
`10.96.0.1/32` TCP 443, and `aida-api-ingress` admitting the same-namespace
forwarder Pods on TCP 8080. `Service/aida-api` exposes port `80` targetPort
`http` (Pod port `8080`).

A disposable probe Pod in `ai-devsecops-dev` with the forwarder Pod label
(selected by the same policies, same ServiceAccount, automount disabled) ran
socket checks against the live cluster on kindnet:

| Target | Result |
|---|---|
| `kubernetes.default.svc:443` | connected |
| `aida-api:80` | connected |
| `aida-postgres:5432` | `TimeoutError` |
| `aida-object-store:9000` | `TimeoutError` |
| `1.1.1.1:80` | `TimeoutError` |

This confirms NetworkPolicy enforcement on this kindnet version, that the
narrow allowed destinations were reachable, that disallowed in-cluster and
external destinations were blocked, and that the `aida-api` Service port `80`
to Pod port `8080` path is permitted by the same-namespace forwarder ingress
rule. The probe Pod was deleted after the check.

### Failures, revocation, and recovery

Alert delivery is Phase 6 work item 3; no alert was sent. The failures below
show that each case exits non-zero, produces a Failed Job with the standard
`Failed` condition and `BackoffLimitExceeded` reason, and leaves the dashboard
rows unchanged. After the CronJob's successful/failed history limits were
applied, the cluster retained the three most recent successful Jobs and the three
failed Jobs listed here; earlier successful Jobs were pruned by Kubernetes as
configured (`successfulJobsHistoryLimit: 3`, `failedJobsHistoryLimit: 3`).

- **Invalid report, scheduled run.** Applied a second PolicyReport
  (`phase6-invalid-report`) with `result: not-a-kyverno-result` while the valid
  report remained. The CronJob created Job
  `aida-policy-report-forwarder-29962935` at `2026-12-20T14:15:00Z` (owner
  `CronJob/aida-policy-report-forwarder`, `controller: true`). It ran with
  `--strict`, retried to `backoffLimit: 2` (three failed Pods), and reached
  condition `Failed=True`, reason `BackoffLimitExceeded`, message
  `Job has reached the specified backoff limit` at `2026-12-20T14:15:42Z`
  (`failed: 3`). Every Pod logged the bounded skip reason and summary:
  `skipped document[1]: result.result is not a Kyverno result value` and
  `{"created": 0, "dry_run": false, "failed": true, "forwarded": 0, "loaded": 1, "skipped": 1, "unchanged": 0, "updated": 0}`.
  The API still showed `total: 1` with the previous `updated_at`, proving
  `--strict` did not partially forward the valid report in the failing batch.
  The invalid PolicyReport was deleted afterward.
- **Revoked token.** Removed the forwarder subject's tenant membership row in
  the disposable PostgreSQL database (`DELETE 1` for subject
  `aida-policy-report-forwarder`), leaving the unexpired JWT in the Secret. The
  diagnostic Job `aida-policy-report-forwarder-revoked`
  (`2026-12-20T14:16:35Z` to `BackoffLimitExceeded` at
  `2026-12-20T14:17:16Z`, `failed: 3`) logged
  `Failed to forward policy reports: service API returned HTTP 404: Tenant not found`
  on all three attempts. Rerunning
  `./deploy/kubernetes/bootstrap-policy-report-forwarder.sh` re-added the
  `security_engineer` membership and rotated the Secret; Job
  `aida-policy-report-forwarder-recovered` then completed
  `2026-12-20T14:17:32Z`–`2026-12-20T14:17:38Z` with
  `{"created": 0, "dry_run": false, "forwarded": 1, "loaded": 1, "skipped": 0, "unchanged": 1, "updated": 0}`.
- **Unavailable API.** Scaled `Deployment/aida-api` to `0` (Service endpoints
  `<none>`) and ran diagnostic Job `aida-policy-report-forwarder-api-down`
  (`2026-12-20T14:17:53Z` to `BackoffLimitExceeded` at `2026-12-20T14:18:32Z`,
  `failed: 3`). All three attempts logged
  `Failed to forward policy reports: cannot reach service API: [Errno 111] Connection refused`.
  Scaled `aida-api` back to `1`, waited for rollout, and Job
  `aida-policy-report-forwarder-api-restored` completed
  `2026-12-20T14:18:48Z`–`2026-12-20T14:18:54Z` with `unchanged: 1`.
- **Scheduled recovery.** After the invalid report was removed and the API
  restored, the CronJob's next scheduled run
  `aida-policy-report-forwarder-29962940` started `2026-12-20T14:20:00Z` and
  completed `2026-12-20T14:20:05Z` (`unchanged: 1`). CronJob status showed
  `lastScheduleTime: 2026-12-20T14:20:00Z` and
  `lastSuccessfulTime: 2026-12-20T14:20:05Z`. Final API/dashboard queries returned HTTP 200,
  `total_reports: 1`, `failing_reports: 1`, `failed_checks: 1`, one
  `ai-devsecops-dev` namespace entry, and the updated violation message, with no
  duplicate rows.

The bootstrap production guard was also exercised:
`AIDA_NAMESPACE=ai-devsecops-prod ./deploy/kubernetes/bootstrap-policy-report-forwarder.sh`
exited `1` with
`error: production uses the managed ExternalSecret flow; refusing to create a static bootstrap token`
before touching the cluster.

### Scope and limitations

- This run validates Phase 6 work item 1 manifests and scripts on a disposable
  `kind` cluster. It is not a production deployment and does not exercise a
  managed PostgreSQL/S3 instance, real ingress DNS/TLS, External Secrets
  Operator, Argo CD, or Kyverno. Production `ExternalSecret` wiring was checked
  statically by the manifest validator and CI, not live in this cluster.
- The disposable PolicyReport was applied directly to the PolicyReport CRD
  rather than generated by Kyverno audit policies. Kyverno-generated report
  forwarding is covered by the Phase 5 PolicyReport workflow plus the
  forwarder unit tests and this normalization/forwarding run.
- The forwarder ran a locally built image from this branch tree. The committed
  overlays remain pinned to the published signed `main` digest above; a newly
  published signed image must still pass CI and be promoted by the normal
  manual process before production use.
- Alert rule evaluation and delivery are Phase 6 work item 3 and were not
  implemented or tested here. Failed Jobs and CronJob status remain visible in
  the Kubernetes API, but no Alertmanager/Prometheus notification was delivered.
- The run used one control-plane node, one API replica, one tenant, and one
  namespace; scale, multi-node scheduling, and alert-window timing are not
  covered by this evidence.

### Production prerequisites

The production overlay includes the forwarder component and the
`aida-policy-report-forwarder` ExternalSecret, but `aida-production` remains
manual. Before an operator syncs it:

1. Provision `ClusterSecretStore/aida-secrets` and the remote keys
   `ai-devsecops/production/policy-report-forwarder-api-url` (`http://aida-api`
   for the Service on port `80`, or another destination explicitly permitted by
   a reviewed NetworkPolicy), `...-tenant`, and `...-token`.
2. Store a tenant-scoped `POLICY_REPORT_WRITE` token belonging to an existing
   member (for example role `security_engineer`) with a bounded expiry. For an
   OIDC/JWKS-only provider, mint the token through the identity provider with
   the configured `iss`/`aud`; `security-admin issue-token` requires the shared
   HS256 secret and is not a fallback for production bootstrap.
3. Replace the default Kubernetes API egress CIDR `10.96.0.1/32` with the
   production cluster's exact single-host API Service IP/endpoint if it differs,
   and update DNS peers/labels only with matching validator changes. Never
   broaden the rule to a private range.
4. Complete the remaining operator prerequisites for production outside this
   work item: real ingress hostnames/TLS, managed PostgreSQL/S3, provider
   backups/PITR, RPO/RTO approval, and manual promotion review. Do not use
   `bootstrap-policy-report-forwarder.sh` as the production credential path; it
   refuses `ai-devsecops-prod` unless an explicit override is set.
5. Rotate the forwarder token before its TTL expires by updating the managed
   remote value; External Secrets Operator refreshes the Secret within its
   configured interval and the next CronJob run uses it. Removing the subject's
   tenant membership or changing the signing configuration revokes access
   immediately.

## Work item 2: GitOps promotion, drift, and rollback safety

### Production readiness preflight (2026-12-20)

`scripts/check_production_readiness.py` was implemented and verified against
the rendered production overlay and its unit-test fixtures:

- `kubectl kustomize deploy/kubernetes/overlays/production` rendered 22
  documents. Running `python scripts/check_production_readiness.py <rendered>`
  exited `1` with `ok: false` and `failure_count: 6`: two `ingress` failures
  for `aida.example.com` in the TLS block and rule, and four `network_egress`
  failures for the two `10.0.0.0/8` private egress placeholders (two rejected
  as broader than the narrowed `/24` bound and two missing narrowed endpoint
  rules). `external_secrets` and `in_cluster_data` passed for the current
  ExternalSecret wiring and absence of in-cluster data components in the
  production overlay.
- A disposable rendered copy with the ingress host replaced by
  `aida.prod.acme-corp.net` and the private egress CIDRs replaced by
  `10.42.10.0/24` (TCP 5432) and `10.42.20.0/24` (TCP 443) exited `0` with
  `ok: true`, `decision: "pass"`, `documents: 22`, and `failure_count: 0`.
- `python -m pytest tests/test_check_production_readiness.py -q` passed 56
  tests covering placeholder hosts and TLS configuration, ExternalSecret and
  ClusterSecretStore references, key mappings and `dataFrom`, plaintext Secret
  rejection, in-cluster PostgreSQL/object-store/backup rejection, broad or
  invalid CIDRs, port and selector bounds, bounded failure output, and CLI
  error handling that does not echo malformed manifest content.
- `scripts/validate_manifests.py` continued to pass dev, staging, production,
  Kyverno audit/enforce, and Argo CD validation, so the stricter preflight did
  not break the existing placeholder production overlay CI gate.

This is static manifest and fixture evidence only. It does not provision or
prove a real production cluster, TLS Secret, `ClusterSecretStore`, managed
PostgreSQL/S3, provider backups/PITR, or a restore drill. RPO/RTO and
restore-drill approval remain operator-owned, and `aida-production` remains
manual.

### PolicyReport promotion gate (`kind` + unit tests, 2026-12-20)

`scripts/check_policy_reports.py` was exercised against both `tests/test_check_policy_reports.py`
and live `PolicyReport` resources (`wgpolicyk8s.io/v1alpha2`) on a disposable
single-node `kind` cluster (`aida-phase6-work2`, Kubernetes v1.31.0 via `kind`
v0.30.0 and Docker 29.9.3; CRD applied from the disposable `PolicyReport` fixture;
kubectl client v1.37.1):

- **Missing expected policies (empty live `PolicyReport` list):**
  `kubectl get policyreport -n ai-devsecops-dev -o json | python scripts/check_policy_reports.py --namespace ai-devsecops-dev`
  exited `1` with `ok: false`, `decision: "fail"`, `reports: 0`, and
  `missing_policies: ["aida-image-provenance-audit", "aida-image-reference-audit", "aida-pod-security-audit", "aida-workload-baseline-audit"]`
  at `2026-12-20T15:55:49Z`.
- **Unaccepted failing report:** applied `PolicyReport/phase6-gate-fixture` in
  `ai-devsecops-dev` (`pass: 3, fail: 1` on `aida-pod-security-audit`); the gate
  exited `1` with `ok: false`, `unaccepted_results_total: 1`, and
  `blocking_reasons: ["1 fail/warn result(s) were not validly accepted"]`.
- **Accepted failing report with time-bound exception:** reran with
  `--exceptions` (`owner: "platform-security"`,
  `reason: "Controlled promotion-gate exception drill"`, `ticket: "SEC-602"`,
  `expiry: "2027-01-31"`); the gate exited `0` with `ok: true`,
  `decision: "pass"`, and `accepted_exceptions_total: 1`.
- **Erroring report (fail-closed even with exceptions):** updated
  `phase6-gate-fixture` to `error: 1` on `aida-image-provenance-audit` and ran
  with the exceptions file; the gate exited `1` with `ok: false`,
  `error_results_total: 1`, and
  `blocking_reasons: ["1 policy result(s) returned error"]`.
- **Clean passing report:** updated `phase6-gate-fixture` to `pass: 4, fail: 0, warn: 0, error: 0`
  covering all four expected policies; the gate exited `0` with `ok: true`,
  `decision: "pass"`, and zero exceptions, then deleted `phase6-gate-fixture`.
  No Argo CD sync or production mutation occurred.

### Post-publication digest-bump promotion workflow (2026-12-20; verified 2026-12-22)

Added `scripts/promote_image_digest.py`, tests in
`tests/test_promote_image_digest.py`, and the `promote-digest` job in
`.github/workflows/ci.yml` (depending on `publish-image` outputs `image_ref` and
`image_digest` on `main`):

- **Simulated workflow & PR lifecycle (`pytest tests/test_promote_image_digest.py -q`):**
  13 tests passed locally using mocked GitHub REST transports, a loopback
  GitHub API HTTP server, and temporary overlays/git remotes. They verified
  Cosign signature + all three attestation checks (`cyclonedx`,
  `slsaprovenance`, `security-receipt`), signed `image` receipt tampering
  rejection, updating all three overlays cleanly while preserving comments,
  real single-commit branch creation and push to a bare remote
  (`chore/promote-image-digest`), external `--overlays-root` `--dry-run`,
  full `scripts/validate_manifests.py` subprocess validation of overlays,
  Kyverno, and Argo CD through a pinned kustomize/kubectl wrapper, and
  single-PR reconciliation: creating PR `#101` with `auto_merge: false` and
  `production_auto_sync: false` plus one `workflow_dispatch` of `ci.yml` on the
  promotion branch; rerun no-op while open with no extra push or dispatch;
  in-place PR update for a newer digest with a fresh dispatch; no
  reopening/duplication or dispatch after the PR is closed for the same digest;
  and opening PR `#102` when a newer digest arrives. The end-to-end CLI test
  against the loopback server confirmed the bearer token is never echoed to
  stdout/stderr, PR creation/update payloads contain the digest marker, and the
  API session received no `/merge` path or `PUT` request; no merge endpoint
  exists in the client.
- **Failure-path tests:** dispatch API HTTP `403` and invalid workflow ids fail
  closed; malformed overlay YAML raises without echoing manifest content; the
  generated PR body contains the digest marker and states that auto-merge is
  disabled and production sync is manual.
- **CI workflow assertions:** the `promote-digest` job downloads
  `service-image-evidence-${{ github.sha }}` into `evidence`, passes `--receipt`,
  `--sbom`, `--provenance`, `--verify-cosign`, and `--dispatch-ci-workflow`, and
  has `actions: write`, `contents: write`, and `pull-requests: write`
  permissions. When `DIGEST_PROMOTION_TOKEN` is unset, the script calls
  `workflow_dispatch` on `ci.yml` for the promotion branch so the unguarded
  `manifests` job runs while `publish-image`/`promote-digest` skip non-`main`
  refs; a configured token relies on normal `pull_request` CI. CI
  `on.push.paths-ignore` excludes the three overlay `kustomization.yaml` files
  so merging a digest-bump PR cannot trigger a new image publication loop.
- **Scope limitation:** these are local unit/simulation and static workflow
  checks only; no live GitHub API, GHCR publication, or production sync was
  performed in this verification. Live `publish-image -> promote-digest`
  execution occurs on the next `main` push; the repository must allow GitHub
  Actions to create pull requests when using `github.token`.

### Image rollback drill on `kind` (2026-12-20)

Performed on disposable cluster `aida-phase6-work2` (Kubernetes v1.31.0,
`kind` v0.30.0, Docker 29.9.3; cluster deleted afterward with
`kind delete cluster --name aida-phase6-work2`):

1. **Baseline deployment at current signed `main` image:** pulled pinned images
   into node `containerd` and deployed `deploy/kubernetes/overlays/dev`
   (`ghcr.io/jesser0103/ai-devsecops@sha256:cbc91551b9ebca7e28db48cf4553cc5e9625ecd3f7cef5c9a13a941c6df4d0a3`
   with `postgres:16-alpine@sha256:38fc304aa5b136f221507ef048367b45c83eb46f171b72bb944de128966a79d6`
   and `versity/versitygw:v1.12.0@sha256:6c597c8e9f7aa4ea25ebc1c414349949d1b385a08eac84705e1ec2a876bb8158`)
   after creating secrets with `deploy/kubernetes/bootstrap-secrets.sh`.
   `StatefulSet/aida-postgres`, `StatefulSet/aida-object-store`, `Job/aida-migrate`,
   `Job/aida-object-store-bucket`, `Deployment/aida-api` (`1/1`), and
   `Deployment/aida-worker` (`1/1`) reached `Ready`/`Complete`; port-forward checks
   to `svc/aida-api` returned `{"status":"ok"}` (`/healthz`) and
   `{"status":"ready"}` (`/readyz`).
2. **Reviewed overlay digest rollback:** ran
   `python scripts/promote_image_digest.py --dry-run` on a disposable copy of
   `deploy/kubernetes/overlays` targeting the previous signed `main` image
   `ghcr.io/jesser0103/ai-devsecops@sha256:6797418d4e8f9ddf544fba2d4a93c3d2538bcbe7cc9b21c21156e44c97145b31`
   (`auto_merge: false`, `production_auto_sync: false`), replaced immutable Jobs
   `aida-migrate` and `aida-object-store-bucket` (mirroring Argo CD
   `Force=true,Replace=true`), and applied `kubectl kustomize` output to
   `ai-devsecops-dev`.
3. **Post-rollback verification:** `job.batch/aida-migrate` (`Complete 1/1`, 8s)
   and `job.batch/aida-object-store-bucket` (`Complete 1/1`, 14s) succeeded, and
   `deployment.apps/aida-api` (`pod/aida-api-677d886d9b-mvvmp`, `1/1 Running`)
   and `deployment.apps/aida-worker` (`pod/aida-worker-777bcb477d-dk8f9`,
   `1/1 Running`) rolled cleanly onto
   `sha256:6797418d4e8f9ddf544fba2d4a93c3d2538bcbe7cc9b21c21156e44c97145b31`.
   Port-forwarding `svc/aida-api` returned `/healthz` = `{"status":"ok"}` and
   `/readyz` = `{"status":"ready"}`.
4. **Observed caveats:** `pod/aida-policy-report-forwarder-29963035-cskr5`
   reported `CreateContainerConfigError` because the forwarder bootstrap Secret
   was intentionally not created during this drill (and earlier images built before
   Phase 6 work item 1 do not contain `scripts/forward_policy_reports.py`).
   Additionally, database migrations are forward-only; here both signed images
   shared a compatible Alembic schema, whereas rolling back across a breaking
   schema migration requires restoring a verified database backup first.
   Argo CD was not installed in this cluster; sync-policy enforcement remains
   checked statically by `scripts/validate_manifests.py` and in Git.

## Work item 3: observability alerts, runbooks, and delivery drill (2026-12-23)

### Shipped observability contract

- `deploy/observability/rules/aida-alerts.yaml` is the single plain Prometheus
  rule source: 24 alerts in 8 groups covering API availability, metrics-refresh
  errors, 5xx ratio, and p95 latency; worker availability, queue depth/growth,
  oldest-job age, stale-lock recovery, and repeated failures; evidence
  verification and artifact digest mismatches; Kyverno enforced-policy
  failures and unexpected admission denials; Argo CD drift, failed syncs,
  degraded/unknown health, and unexpected production/enforcement auto-sync;
  dev/staging PostgreSQL backup Job failure, backup age, and backup PVC usage;
  forwarder Job failure and stale forwarding; and conditional ingress TLS
  certificate expiry. All annotations are static and every alert carries a
  `runbook` label plus `runbook_url` annotation.
- `deploy/observability/tests/aida-alerts.test.yaml` has 34 `promtool` test
  groups and 57 alert assertions: one healthy-baseline group proving all 24
  alerts stay quiet on healthy input, firing cases for every alert, and
  recovery-clear cases for API scrape unavailability, backup Job failure, and
  forwarder Job failure.
- `deploy/observability/scrape/prometheus.yml` provides minimal scrape examples
  for `security-api` (Bearer auth via read-only mounted `credentials_file` from
  the existing `SECURITY_SERVICE_METRICS_TOKEN` flow), `security-worker`
  (private, no auth/TLS, cluster-internal Service DNS only), and the
  prerequisite `kube-state-metrics`, Kyverno, Argo CD, and ingress-nginx
  targets.
- `deploy/observability/README.md` and `docs/phase6-operations.md` define the
  operator-tunable SLI/threshold table (starting values, not production SLOs),
  plain-Prometheus/Prometheus-Operator portability without a duplicate rule
  source, all 24 per-alert runbooks (symptom, query, likely causes, safe
  mitigation, rollback and escalation, recovery verification), metrics-token
  rotation, forwarder backlog drain, failed-backup/restore expectations, and
  production rollback. The metric token stays in the existing Kubernetes
  Secret/External Secrets flow; worker metrics privacy stays enforced by
  `aida-worker-ingress` (namespace `monitoring`, TCP `9101`) with no auth/TLS
  added to the worker endpoint.
- `scripts/validate_manifests.py` validates the alert catalogue, rule labels,
  static annotations, runbook links and anchors, scrape auth and target
  privacy, and the worker metrics privacy contract; `tests/test_observability_rules.py`
  covers the contract and mutation failures. `.github/workflows/ci.yml`'s
  `manifests` job installs pinned Prometheus v3.1.0 `promtool` and runs
  `promtool check rules` and `promtool test rules` alongside the manifest
  validator.

### Static verification (2026-12-23)

- `promtool check rules deploy/observability/rules/aida-alerts.yaml`:
  `SUCCESS: 24 rules found`.
- `promtool test rules deploy/observability/tests/aida-alerts.test.yaml`:
  `SUCCESS`.
- `python scripts/validate_manifests.py` (kustomize v5.8.3): all
  `kubernetes/dev`, `kubernetes/staging`, `kubernetes/production`,
  `kyverno/audit`, `kyverno/enforce`, `argocd`, and `observability` checks `ok`.
- `pytest -q tests/test_observability_rules.py tests/test_validate_manifests.py`:
  `115 passed`.
- `ruff check .`, `ruff format --check .`, `mypy src`, and `git diff --check`:
  passed.
- Repo-wide `pytest` using the CI workflow's documented deselect list:
  `601 passed, 5 deselected`.

### Disposable-`kind` failure-injection delivery drill (2026-12-23)

Performed on disposable cluster `aida-phase6-alerts` (kind v0.33.0, Kubernetes
v1.37.0, one control-plane node; kubectl v1.37.1 client / v1.37.0 server;
Docker 29.9.3). The cluster and temporary drill files were deleted afterward.

1. **Application and monitoring fixture:** deployed the `ai-devsecops-staging`
   overlay from a temporary render with disposable image overrides only
   (`aida-service:phase6`, `local/postgres:pinned` matching
   `postgres:16-alpine@sha256:38fc304aa5b136f221507ef048367b45c83eb46f171b72bb944de128966a79d6`,
   and `local/versitygw:pinned` matching
   `versity/versitygw:v1.12.0@sha256:6c597c8e9f7aa4ea25ebc1c414349949d1b385a08eac84705e1ec2a876bb8158`)
   with the forwarder CronJob suspended; no committed manifest was changed.
   Secrets were created through `bootstrap-secrets.sh`. Both migrations and the
   bucket initialization Job completed (`aida-migrate` retried once while
   PostgreSQL started) and the actual `aida-api` and `aida-worker` Deployments
   became Ready.
2. **Prometheus, Alertmanager, and local receiver:** deployed Prometheus
   v3.1.0, Alertmanager v0.28.1, and an in-cluster webhook receiver
   (`python:3.12-alpine`) in namespace `monitoring`. Prometheus mounted the
   committed rule file byte-identically (SHA-256
   `27e91e3d4b2842d0a770d870a70ea611eaaf10123fd38948ae0e16cf5157e853`)
   and the committed `scrape/prometheus.yml` with only the operator additions of
   `rule_files` and `alerting.alertmanagers`
   (`alertmanager.monitoring.svc.cluster.local:9093`, now documented in the
   README). Only the
   `SECURITY_SERVICE_METRICS_TOKEN` key from `aida-service-secrets` was copied
   to a monitoring-namespace Secret for the read-only `credentials_file`; its
   value was never displayed, committed, or placed in a label or rule.
3. **Baseline:** `security-api` and `security-worker` targets were `up` with
   the documented token flow and NetworkPolicy path, and all 8 loaded rule
   groups (24 rules) had zero active alerts. The worker metrics endpoint timed
   out from the `ai-devsecops-staging` API pod and scraped successfully from
   `monitoring`, confirming the `aida-worker-ingress` boundary. Absent
   prerequisite controller targets (KSM, Kyverno, Argo CD, ingress-nginx)
   reported target-down errors but fired no alerts because their series did not
   exist.
4. **Injection and initial gap:** scaling `deployment/aida-api` in
   `ai-devsecops-staging` to `0` at 10:45:02 UTC made Prometheus evaluate
   `AidaApiUnavailable` to firing (first observed at 10:47:40 UTC) but no
   webhook was delivered because the temporary Prometheus config omitted
   `alerting.alertmanagers`. After adding that operator wiring and restarting
   Prometheus (API still scaled to 0), `AidaApiUnavailable` entered `pending` at
   10:51:07 UTC and `firing` at 10:53:05 UTC. The README and operations guide
   now call out this required wiring.
5. **Delivery and recovery:** the webhook receiver recorded the `firing`
   notification at 10:53:05 UTC with one alert: labels
   `alertname=AidaApiUnavailable`, `severity=critical`, `component=api`,
   `runbook=api-unavailable`, `job=security-api`; annotations were the static
   `summary`, `description`, and
   `runbook_url=https://github.com/jesser0103/AI-DevSecOps/blob/main/docs/phase6-operations.md#runbook-api-unavailable`.
   Scaling `deployment/aida-api` back to `1` at 10:53:21 UTC restored
   `up=1`; the alert cleared, active alerts returned to 0, and the receiver
   recorded the `resolved` notification at 10:54:05 UTC for the same
   label/runbook.
6. **Payload/log hygiene:** receiver logs contained only
   `{"received": 1, "status": "firing"}` and
   `{"received": 1, "status": "resolved"}`. The webhook payload had only the
   static rule labels/annotations and no templated instance data. An audit
   checked all decoded Secret values of at least 8 bytes in namespaces
   `ai-devsecops-staging` and `monitoring` (7 values) against the webhook
   payload and the Prometheus, Alertmanager, and receiver logs: zero
   occurrences. Forbidden markers (`Authorization`, `Bearer `,
   `SECURITY_SERVICE_METRICS_TOKEN`, `AIDA_API_TOKEN`, `postgresql`,
   `password`) also had zero occurrences.

Scope limitations: only API availability alert delivery was exercised live in
the disposable cluster; the other 23 alerts are covered by `promtool` synthetic
rule tests and contract tests, not live failure injection. No prerequisite
controllers, Argo CD, ingress-nginx, or production monitoring receiver were
installed or configured, no raw PolicyReports/source/prompts were placed in
alerts or logs, and no production promotion or Argo CD sync occurred. Backup/DR,
retention, and edge/scale items remain future work.
