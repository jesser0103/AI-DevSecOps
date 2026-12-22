# Phase 6: Day-2 operations

This guide covers the operational paths added in Phase 6: the automated
in-cluster PolicyReport forwarder, post-publication image digest promotion, live
PolicyReport promotion gating, production readiness preflight, and reviewed
image rollback. Kyverno PolicyReports and signed
receipts remain the system of record; rows forwarded into the security service
are an operational index for the tenant dashboard, not portable proof.

Acceptance evidence from disposable `kind` clusters is recorded in
[`phase6-acceptance.md`](phase6-acceptance.md). A disposable-cluster pass proves
the manifests and scripts, not that a production cluster has been provisioned.
Production and policy enforcement remain manually promoted.

## In-cluster PolicyReport forwarder

Each workload overlay includes
`deploy/kubernetes/components/policy-report-forwarder`:

| Resource | Name | Contract |
|---|---|---|
| ServiceAccount | `aida-policy-report-forwarder` | No token automount; projected token only |
| Role / RoleBinding | `aida-policy-report-forwarder` | Namespace-scoped `get`/`list` on `wgpolicyk8s.io` `policyreports` only |
| NetworkPolicy | `aida-policy-report-forwarder-egress` | Egress-only: DNS, `aida-api` pods `:8080`, Kubernetes API `:443` |
| CronJob | `aida-policy-report-forwarder` | Every 5 minutes (`*/5 * * * *`, UTC), `concurrencyPolicy: Forbid` |
| Secret | `aida-policy-report-forwarder` | `AIDA_API_URL`, `AIDA_TENANT`, `AIDA_API_TOKEN` (not in Git) |

The CronJob runs the digest-pinned service image with:

```text
/app/.venv/bin/python /app/scripts/forward_policy_reports.py --from-cluster --strict
```

`--from-cluster` reads the projected ServiceAccount token, CA bundle, and
namespace; lists `PolicyReports` through the Kubernetes API for that namespace
only; normalizes and sanitizes them; and posts batches of up to 100 reports to
`<AIDA_API_URL>/api/v1/tenants/<AIDA_TENANT>/policy-reports/ingest`.
`--strict` makes any malformed, excluded, or duplicate-key report fail the
Job without forwarding that batch.

The forwarder pod carries `app.kubernetes.io/part-of: ai-devsecops-automation`
rather than `ai-devsecops`. This deliberately keeps it out of the broader
`aida-app-egress` policy so its egress is limited to the three rules above. Do
not change that label without reviewing every NetworkPolicy that selects on
`app.kubernetes.io/part-of`.

### CronJob behavior and bounds

- `concurrencyPolicy: Forbid` prevents overlapping runs.
- `startingDeadlineSeconds: 300`, `activeDeadlineSeconds: 300`, and
  `backoffLimit: 2` bound scheduling and retries; a run that fails or exceeds
  its deadline leaves a failed Job.
- `successfulJobsHistoryLimit: 3` and `failedJobsHistoryLimit: 3` keep recent
  outcomes for inspection without unbounded Job accumulation.
- Reruns are idempotent. Reports are keyed by kind, namespace, and name; the
  API returns `created`, `updated`, or `unchanged` and does not duplicate rows.
- The script prints only a bounded JSON summary (`loaded`, `forwarded`,
  `created`, `updated`, `unchanged`, `skipped`) on success and bounded error
  messages on failure. It never logs the token, Authorization header, raw
  report labels, annotations, or rule properties.
- The container receives the token only from the `aida-policy-report-forwarder`
  Secret through `envFrom`; the command line carries only `--from-cluster` and
  `--strict`. Token values do not appear in process arguments or logs.

### NetworkPolicy prerequisites

The component ships narrow default peers:

- DNS: namespace `kube-system`, pod label `k8s-app: kube-dns`, UDP/TCP `53`;
- service API: pods labeled `app.kubernetes.io/name: aida-api` in the forwarder
  namespace, TCP `8080` (the container port behind the `aida-api` Service; the
  Service itself exposes port `80`). The API ingress policy
  `aida-api-ingress` adds a matching same-namespace ingress rule from
  `app.kubernetes.io/name: aida-policy-report-forwarder` pods on TCP `8080`;
- Kubernetes API: a single-host `ipBlock` CIDR, TCP `443`, default
  `10.96.0.1/32` (the default `kubernetes` Service ClusterIP).

Before syncing a cluster whose Kubernetes API Service IP or API endpoint
differs, replace `10.96.0.1/32` in
`deploy/kubernetes/components/policy-report-forwarder/networkpolicy.yaml` with
the exact single-host address. Never widen it to a private range, and never add
an exception for the metadata address or a broad egress rule. If the cluster
also uses different DNS pod labels or namespaces, update the DNS peer and the
validator tests together. `scripts/validate_manifests.py` fails on broadened
CIDRs, exceptions, extra ports, extra rules, missing or broadened
`aida-api-ingress` allowance, or pod labels that another NetworkPolicy selects.

## Forwarder credential

The forwarder authenticates with a tenant-scoped JWT carrying
`policy_report:write`. In the shipped RBAC matrix, the `security_engineer` role
has that permission. The credential must belong to an existing tenant member;
the API checks membership on every request, so removing the member revokes the
token immediately.

### Production (managed secret store)

Production never uses the static bootstrap script for the forwarder. The
`aida-production` Application includes
`deploy/kubernetes/components/external-secrets/policy-report-forwarder-external-secret.yaml`,
which syncs the Secret `aida-policy-report-forwarder` from
`ClusterSecretStore/aida-secrets` every hour in sync wave `-2`:

| Secret key | Remote key |
|---|---|
| `AIDA_API_URL` | `ai-devsecops/production/policy-report-forwarder-api-url` |
| `AIDA_TENANT` | `ai-devsecops/production/policy-report-forwarder-tenant` |
| `AIDA_API_TOKEN` | `ai-devsecops/production/policy-report-forwarder-token` |

Operator prerequisites before syncing `aida-production`:

1. Create `ClusterSecretStore/aida-secrets` and the three remote values above.
2. Ensure the token's subject is a tenant member with permission to write
   PolicyReports (for example role `security_engineer` in `AIDA_TENANT`).
3. Set `AIDA_API_URL` to the in-cluster API URL (`http://aida-api`, using the
   Service's port 80) or another destination explicitly permitted by the
   forwarder NetworkPolicy; any different destination requires a reviewed
   NetworkPolicy and validator change.
4. Confirm the Kubernetes API egress CIDR matches the production cluster, then
   sync `aida-production` manually and review the diff.

External Secrets Operator owns the resulting Secret, refreshes it when the
remote values change (default `refreshInterval: 1h`), retains it on deletion,
and recreates it if it drifts. Replacing the Secret does not revoke an already
issued JWT; rotate/revoke by updating the managed value (and, for emergency
revocation, removing the membership or rotating the signing configuration).

If the production service uses an OIDC/JWKS provider instead of the shared
HS256 secret, `security-admin issue-token` is not available. Mint the automation
token through the identity provider with the configured `iss`/`aud` claims and
a bounded expiry, then store it in the managed secret key above.

### Development and staging (bootstrap flow)

Development and staging use the bootstrap Secret created by
`deploy/kubernetes/bootstrap-policy-report-forwarder.sh`. It is idempotent and
only supports non-production namespaces; it refuses `ai-devsecops-prod` unless
`AIDA_ALLOW_PRODUCTION_BOOTSTRAP=1` is explicitly set.

Prerequisites:

- the namespace exists and `deployment/aida-api` is rolled out;
- the target tenant exists (use `AIDA_BOOTSTRAP_TENANT=1
  ./deploy/kubernetes/bootstrap-secrets.sh` once after the API is healthy);
- the API image includes the `security-admin issue-token` command; builds from
  this change include it, so publish and promote a signed service image before
  relying on the bootstrap script against a cluster still running an older
  pinned digest;

Run it after the first sync:

```bash
AIDA_NAMESPACE=ai-devsecops-staging \
AIDA_TENANT=demo \
./deploy/kubernetes/bootstrap-policy-report-forwarder.sh
```

What the script does:

1. runs `security-admin add-member --tenant <tenant> --subject
   aida-policy-report-forwarder --role security_engineer` inside the API pod;
2. runs `security-admin issue-token --tenant <tenant> --subject
   aida-policy-report-forwarder --ttl-seconds <ttl>` inside the API pod;
   `issue-token` requires the configured HS256 shared secret, respects
   `SECURITY_SERVICE_JWT_ISSUER` / `SECURITY_SERVICE_JWT_AUDIENCE`, and rejects
   subjects that are not existing tenant members;
3. writes `AIDA_API_URL` (`http://aida-api` by default), `AIDA_TENANT`, and the
   minted token to a private `mktemp -d` directory (`umask 077`, removed on
   exit), and applies the `aida-policy-report-forwarder` Secret from that
   directory.

The token is not printed to the terminal by the script and is never placed in
script arguments or logs. Override defaults with `AIDA_FORWARDER_SUBJECT`,
`AIDA_FORWARDER_ROLE`, `AIDA_FORWARDER_API_URL`,
`AIDA_FORWARDER_TOKEN_TTL_SECONDS`, `AIDA_FORWARDER_SECRET_NAME`, or
`AIDA_API_DEPLOYMENT`.

### Expiry and rotation

- `security-admin issue-token` enforces a TTL between `60` and `2592000`
  seconds (30 days). The bootstrap script defaults to `604800` seconds (7 days).
- Rotate before expiry:
  - development/staging: rerun `bootstrap-policy-report-forwarder.sh` (it
    replaces the Secret with a fresh token and reasserts membership);
  - production: update the managed remote value for
    `ai-devsecops/production/policy-report-forwarder-token`; External Secrets
    Operator refreshes the Secret within the configured refresh interval.
- The next CronJob pod reads the updated Secret; no Deployment restart is
  required for the forwarder. An already-issued token remains valid until its
  `exp` unless the membership is removed or the signing configuration changes.
- Do not extend TTLs beyond 30 days. For an emergency revocation in
  development/staging, remove the membership with the admin CLI and/or rotate
  `SECURITY_SERVICE_JWT_SECRET` (rotating a shared HS256 secret invalidates all
  HS256 tokens and requires restarting the API/worker after updating the
  Secret).

## Production promotion preflight

Before syncing `aida-production`, run the read-only readiness preflight against
the rendered production overlay:

```bash
python scripts/check_production_readiness.py
# Or render explicitly (kustomize must be on PATH):
kustomize build deploy/kubernetes/overlays/production \
  | python scripts/check_production_readiness.py -
```

The command never contacts a cluster or triggers Argo CD. It writes one JSON
summary to stdout, bounded failure lines to stderr, and exits `0` only when
every check passes. Unreadable or invalid input fails closed with
`check: "input"` and exit `1`.

| Check | Requirement |
|---|---|
| `ingress` | Exactly one Ingress. Every rule host is a concrete lowercase DNS name covered by a TLS block, and each TLS block has a valid non-placeholder `secretName`. Placeholder or reserved names such as `aida.example.com`, `aida-staging.example.com`, `example.net`, `*.test`, `*.invalid`, `placeholder`, `todo`, and template markers are rejected. |
| `external_secrets` | No plaintext `Secret` resources. Exactly `ExternalSecret/aida-service-secrets` and `ExternalSecret/aida-policy-report-forwarder`; both reference `ClusterSecretStore/aida-secrets`, target a Secret of the same name, and map explicit, distinct, non-placeholder remote keys through `spec.data` (no `dataFrom`). The service ExternalSecret must map all three service keys; the forwarder must map exactly `AIDA_API_URL`, `AIDA_TENANT`, and `AIDA_API_TOKEN`. |
| `in_cluster_data` | No resource named for or labeled as an in-cluster PostgreSQL, object-store, or backup component, and no workload container using an in-cluster data/backup image marker (`postgres`, `versitygw`, `minio`). |
| `network_egress` | Required policies `aida-default-deny`, `aida-app-egress`, and `aida-policy-report-forwarder-egress` remain present. Every egress rule declares explicit ports (no `endPort` ranges) and destinations, and peer selectors cannot be empty or broad. `aida-app-egress` must include narrowed private endpoint rules for TCP `5432` and `443` with CIDRs `/24` or narrower; public rules allow only TCP `22`/`443`, and `0.0.0.0/0` must exclude `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, and `169.254.0.0/16`. Private CIDRs must fit one private range without recreating it, may allow only TCP `5432`/`443`, and must not overlap link-local/metadata addresses. The forwarder Kubernetes API route must remain a private single-host `/32` on TCP `443`. |

The checked-in production overlay intentionally fails this preflight: it still
contains the `aida.example.com` ingress placeholder and the two broad
`10.0.0.0/8` egress placeholders. Replace the host and both endpoint CIDRs with
reviewed production values, provision the TLS Secret and
`ClusterSecretStore`, and confirm the updated overlay exits `0`. Unit tests
cover both sides: the repository placeholder values are rejected and a fully
replaced test configuration is accepted.

The preflight verifies manifests only. It cannot prove that the TLS Secret,
`ClusterSecretStore`, managed PostgreSQL/S3, or provider backups/PITR exist,
nor that a restore drill succeeded. Manual operator approval for RPO/RTO and
the restore drill is still required before any manual sync of
`aida-production`; never auto-sync or auto-merge production changes.

## Operating and troubleshooting

Inspect forwarder status without dumping Secret data:

```bash
kubectl get cronjob aida-policy-report-forwarder -n "$AIDA_NAMESPACE"
kubectl get jobs -n "$AIDA_NAMESPACE"
kubectl get pods -n "$AIDA_NAMESPACE" \
  -l app.kubernetes.io/name=aida-policy-report-forwarder
kubectl logs -n "$AIDA_NAMESPACE" job/<job-name>
```

Trigger a one-off confirmation Job if needed (diagnostics only; scheduled runs
remain the normal path):

```bash
kubectl create job --from=cronjob/aida-policy-report-forwarder \
  -n "$AIDA_NAMESPACE" aida-policy-report-forwarder-manual
```

`status.lastSuccessfulTime` and `status.lastScheduleTime` on the CronJob plus
the Job `Complete`/`Failed` conditions and reason (`BackoffLimitExceeded`,
`DeadlineExceeded`) are the status signals for alerting. Prometheus alert rules
and delivery windows are owned by Phase 6 work item 3; until those are shipped
and configured, failed Jobs remain visible in the Kubernetes API but no
cluster-side alert is delivered.

Verify the dashboard index with a read token for the same tenant:

```bash
curl -fsS -H "Authorization: Bearer $AIDA_READ_TOKEN" \
  "http://127.0.0.1:8080/api/v1/tenants/demo/policy-reports"
curl -fsS -H "Authorization: Bearer $AIDA_READ_TOKEN" \
  "http://127.0.0.1:8080/api/v1/tenants/demo/dashboard"
```

Common failures:

| Symptom | Cause and action |
|---|---|
| `Kubernetes API returned HTTP 403` | ServiceAccount missing/misbound, wrong namespace, or `AIDA_NAMESPACE` does not match the pod namespace. Verify the Role/RoleBinding in the same namespace; nothing outside the namespace is readable by design. |
| `Kubernetes API returned HTTP 401` | Projected token invalid or expired; confirm the projected volume, ServiceAccount, and API server. |
| Connection timeout to Kubernetes API | Egress NetworkPolicy CIDR does not match the cluster's API Service IP/endpoint. Replace only the single-host CIDR and re-validate. |
| Connection timeout to `aida-api` or DNS | NetworkPolicy peers/labels differ in this cluster or the `aida-api-ingress` same-namespace forwarder rule is missing; align labels and keep the rules minimal. |
| `service API returned HTTP 401` | Forwarder JWT expired, wrong `iss`/`aud`, or wrong signing configuration. Rotate the credential; never print the token while debugging. |
| `service API returned HTTP 403` | Subject lacks `policy_report:write` in the target tenant (membership removed or role too low). Reassert the member role or rotate through the documented flow. |
| `service API returned HTTP 404` | `AIDA_TENANT` does not exist or the subject is not a member. Check the tenant slug and membership. |
| `skipped ...` plus failed Job under `--strict` | A malformed, excluded, or duplicate-key report was listed. Inspect the bounded skip reason in Job logs and the raw PolicyReport; fix the report source. |
| Job `Failed` with `DeadlineExceeded` | API or Kubernetes API was unavailable/slow or retries exceeded the deadline. Check API health and NetworkPolicy, then wait for the next schedule or run a diagnostic Job. |
| CronJob has no successful runs | Check `suspend`, schedule, cluster schedule, image pull, Secret existence, and API rollout; inspect the latest Job/pod events. |

### Log and secret safety

- Never run `kubectl get secret -o yaml`, `kubectl describe secret`, or print
  `$AIDA_API_TOKEN` into terminal logs, CI output, tickets, or documentation.
- Do not add debug flags that dump request headers, environment variables, or
  raw PolicyReports. Logs should contain only the bounded summary, bounded skip
  reasons, and error text produced by the script.
- The bootstrap script generates the token inside the API pod, pipes it into a
  `umask 077` temporary directory captured with `tr -d '\r\n'`, and removes the
  directory with an `EXIT` trap. Keep the temporary-file flow; do not switch to
  passing the token as a CLI argument or environment variable on the operator
  host.
- Do not copy the forwarder Secret into another namespace or widen its RBAC.
  The forwarder ServiceAccount intentionally cannot read Secrets or list
  PolicyReports in other namespaces.

## Post-publication image digest promotion

After `publish-image` pushes, signs, and attests a new `main` container image in
`.github/workflows/ci.yml`, the `promote-digest` job runs
`scripts/promote_image_digest.py`:

1. Downloads `service-image-evidence-<commit-sha>` with
   `actions/download-artifact` (`service-image-sbom.cdx.json`,
   `service-image-provenance.json`, and `service-image-receipt.json`) and verifies
   both the keyless Cosign signature/attestations (`cyclonedx`, `slsaprovenance`,
   and `https://ai-devsecops.dev/attestations/security-receipt/v1` from
   `.github/workflows/ci.yml@refs/heads/main`) and the image security receipt
   (the same checks as `python -m security_py.receipts.image verify`).
2. Rewrites `images[].digest` across `deploy/kubernetes/overlays/dev`,
   `deploy/kubernetes/overlays/staging`, and
   `deploy/kubernetes/overlays/production` in a single commit on branch
   `chore/promote-image-digest`, then runs `scripts/validate_manifests.py`
   before pushing.
3. Reconciles at most one pull request to `main` using an embedded digest marker
   (`<!-- aida-image-digest: sha256:... -->`):
   - if an open PR already targets the exact digest, reruns are a no-op;
   - if an open PR targets an older digest, the existing PR branch and body are
     updated in place rather than opening a duplicate PR;
   - if a closed (or non-merged dismissed) PR already exists for the exact same
     digest, it is never reopened or duplicated until a new digest is
     published;
   - auto-merge and production Argo CD auto-sync are never enabled.

Repository token behavior: `promote-digest` uses
`secrets.DIGEST_PROMOTION_TOKEN` when configured. In that case GitHub triggers
`pull_request` CI on the opened/updated promotion branch automatically. When
the secret is not configured, the job falls back to `github.token`; because
`GITHUB_TOKEN` events cannot trigger `pull_request` workflows, the script calls
the GitHub REST API `workflow_dispatch` endpoint for `ci.yml` on
`chore/promote-image-digest` (requiring the job's `actions: write` permission
and a repository that allows GitHub Actions to create pull requests). That
dispatched CI run executes the `manifests` gate and the other CI jobs;
`publish-image` and `promote-digest` skip non-`main` refs. Always verify the
`manifests`, Kyverno, and overlay checks are green on the promotion PR before
merging. The REST client never calls a pull-request merge endpoint. CI dispatch
happens before a PR is created or its body marker is updated, so a dispatch
failure leaves the PR absent or not yet marked current and a rerun retries it.
The `promote-digest` job uses a non-cancelling concurrency group to serialize
concurrent publications and prevent duplicate PR creation races.

Overlay-only changes are excluded from the CI `push` trigger with
`on.push.paths-ignore` for the three overlay `kustomization.yaml` files, so
merging a digest-bump PR does not republish the image and start another
promotion loop. Pull requests still run CI, and code or policy changes to
`main` still publish and promote a new digest. Production sync remains manual.

To preview which overlays would change locally without modifying files, pushing,
or opening a PR (manifest validation runs against a temporary copy):

```bash
python scripts/promote_image_digest.py \
  --image-ref "ghcr.io/jesser0103/ai-devsecops@sha256:<digest>" \
  --commit-sha "<40-char-commit-sha>" \
  --dry-run
```

## Live PolicyReport promotion gate

Before promoting `aida-policies-enforce` or manually syncing `aida-production`,
run the read-only promotion gate in `scripts/check_policy_reports.py`:

```bash
# Inside a cluster with forwarder/reader RBAC:
python scripts/check_policy_reports.py --from-cluster --namespace ai-devsecops-staging

# Or from kubectl output for any target namespace:
kubectl get policyreport -n ai-devsecops-staging -o json \
  | python scripts/check_policy_reports.py --namespace ai-devsecops-staging
```

The gate fails closed (exits `1`) when:

- any default expected policy (`aida-image-provenance-audit`,
  `aida-image-reference-audit`, `aida-pod-security-audit`,
  `aida-workload-baseline-audit`) is missing from reported results;
- any in-scope report is malformed or duplicated, or contains a `result: error`
  entry (errors cannot be suppressed with exceptions); reports excluded by the
  selected `--namespace` filter are counted in `filtered_reports`;
- any `fail` or `warn` entry lacks a matching, non-expired exception entry.

To accept a reviewed staging `fail` or `warn` temporarily, pass `--exceptions`:

```json
{
  "exceptions": [
    {
      "kind": "PolicyReport",
      "namespace": "ai-devsecops-staging",
      "report": "aida-pod-example",
      "policy": "aida-pod-security-audit",
      "rule": "validation",
      "owner": "platform-security",
      "reason": "Tracked remediation window",
      "ticket": "SEC-602",
      "expiry": "2027-01-31"
    }
  ]
}
```

Expiry dates are inclusive in UTC (`YYYY-MM-DD`). Save the single-line JSON
summary written to stdout with the promotion record; `check_policy_reports.py`
is read-only and never syncs Argo CD or modifies cluster state. Argo CD status
alerting rules (`OutOfSync`, failed sync, degraded/unknown health, and unexpected
production auto-sync) are delivered in Phase 6 work item 3.

## Reviewed rollback procedure

Rollback returns the overlays to the **previous signed, attested image digest**
(never a mutable tag) through a reviewed Git change and manual Argo CD sync:

1. **Check database compatibility first.** Alembic migrations under
   `src/security_py/migrations` are **forward-only**. Verify whether the target
   previous digest is compatible with the live database schema. If an
   incompatible forward migration has already run, restore PostgreSQL from a
   verified backup (`pg_restore` / managed provider PITR; see
   [`phase5-kubernetes.md`](phase5-kubernetes.md#postgresql-backups) and
   [`phase4-service.md`](phase4-service.md#phase-4-limitations)) before downgrading
   application pods.
2. **Verify the previous image and update overlays in a PR:**

   ```bash
   cosign verify \
     --certificate-identity "https://github.com/jesser0103/AI-DevSecOps/.github/workflows/ci.yml@refs/heads/main" \
     --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
     "ghcr.io/jesser0103/ai-devsecops@sha256:<previous-digest>"
   ```

   Open a reviewed PR that restores the `ghcr.io/jesser0103/ai-devsecops`
   `images[].digest` entry to the previous signed digest in
   `deploy/kubernetes/overlays/{dev,staging,production}`. You can run
   `python scripts/promote_image_digest.py --image-ref "ghcr.io/jesser0103/ai-devsecops@sha256:<previous-digest>" --commit-sha "<previous-main-sha>" --dry-run`
   first to confirm the affected files; `--dry-run` validates a temporary copy
   and does not modify overlays. Because the default promotion branch already
   has closed PRs for earlier digests, create the rollback PR manually or via a
   distinct `--head-branch` (for example `chore/rollback-image-digest`) rather
   than relying on the default closed-PR suppression path. Review the diff
   across `deploy/kubernetes/overlays/{dev,staging,production}` (and confirm the
   target digest satisfies `PolicyReportForwarder` / workload expectations if
   those components are enabled), wait for green CI checks, and merge the
   rollback PR.
3. **Sync and verify health.** Let Argo CD reconcile non-production or sync
   `aida-production` manually. Notice that `Job/aida-migrate` and
   `Job/aida-object-store-bucket` carry `Force=true,Replace=true` annotations so
   Argo CD replaces immutable Job templates when the digest changes (when
   applying directly via `kubectl`, delete and recreate those Jobs before
   `kubectl apply`):

   ```bash
   argocd app sync aida-production
   argocd app wait aida-production --health
   kubectl rollout status deployment/aida-api -n ai-devsecops-prod
   kubectl rollout status deployment/aida-worker -n ai-devsecops-prod
   ```

   Confirm `/healthz`, `/readyz`, worker health, and PolicyReports on the restored
   signed digest before resuming normal promotions.
