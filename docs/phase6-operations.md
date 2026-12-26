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

Explicit production prerequisites (all operator-owned; none are provisioned by
this repository):

- `ClusterSecretStore/aida-secrets` and the remote values for the service
  (`DATABASE_URL`, `JWT_SECRET`, `METRICS_TOKEN` and any provider credentials)
  and forwarder (`policy-report-forwarder-api-url`, `-tenant`, `-token`) keys,
  with object-store/offsite credentials in the managed secret store;
- real lowercase Ingress hostnames, a valid TLS Secret, and externally managed
  DNS/certificate renewal (replace placeholders before sync);
- managed PostgreSQL with TLS, connection budget sized for the chosen replica
  counts, provider-managed automated backups, PITR, offsite/cross-region copy,
  documented RPO/RTO approved by the owner, and a completed provider restore
  drill (the in-cluster backup/offsite/restore-drill/retention components are
  rejected in production);
- managed S3/object store with TLS, versioning/lifecycle/retention approved for
  audit evidence, separate encryption key custody, and narrowed private egress
  CIDRs (replace the `10.0.0.0/8` placeholders);
- a production monitoring receiver/Alertmanager with `alerting.alertmanagers`
  and `rule_files`/PrometheusRule wiring, a read-only mounted
  `credentials_file` for `SECURITY_SERVICE_METRICS_TOKEN`, and a shared edge
  rate-limit layer in front of any multi-replica ingress controller;
- production image digests signed/attested through the promotion gate, and
  manual sync approval for `aida-production` and `aida-policies-enforce`.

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
and `promtool` unit tests for failed and stale forwarder runs ship in
`deploy/observability/` (see the `policy-report-forwarder-job-failed` and
`policy-report-forwarder-stale` runbooks below); alert delivery still requires
the cluster's Alertmanager receiver to be configured by the operator.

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

## Backup copies, offsite encryption, restore drills, and retention

These controls are opt-in for development and staging only. None of the three
components (`offsite-backup`, `restore-drill`, `artifact-retention`) is included
in `deploy/kubernetes/overlays/{dev,staging,production}` by default. Production
never installs these in-cluster data/DR Jobs; it keeps provider-managed
PostgreSQL backups, point-in-time recovery (PITR), offsite replication,
provider restore tooling, and object-lifecycle retention, which are
operator-owned prerequisites listed in
[`phase6-acceptance.md`](phase6-acceptance.md). The production preflight and
overlay validator reject these components and their resources in production.

<a id="backup-offsite-copy"></a>
### Verified backups and opt-in offsite copies

The nightly `aida-postgres-backup` CronJob (dev/staging) runs `pg_dump -Fc`,
verifies the archive with `pg_restore --list`, and writes a one-line
`<64-hex-sha256>  <archive-name>` sidecar at
`/backups/aida-<timestamp>.dump.sha256` next to the archive. It verifies the
sidecar with `sha256sum -c`, removes a partial dump and sidecar if the run
fails before verification, and prunes expired `.dump` files together with
their `.sha256` sidecars using `BACKUP_RETENTION_DAYS` (default `7`). Local
retention on the PVC is separate from offsite retention.

The opt-in `deploy/kubernetes/components/offsite-backup` component adds:

| Resource | Contract |
|---|---|
| ServiceAccount | `aida-offsite-backup` (no token automount) |
| NetworkPolicy | `aida-offsite-backup-egress`: DNS, in-cluster object-store TCP 9000, and public TCP 443 excluding private/link-local ranges; distinct pod label so it does not inherit `aida-app-egress` |
| CronJob | `aida-offsite-backup`, daily `47 3 * * *` UTC (after the 02:17 backup), `Forbid`, bounded deadlines, read-only backup PVC, bounded `/scratch` and `/tmp` `emptyDir` |
| Secret input | `aida-offsite-secrets` via `envFrom` (never mounted on the backup PVC and never stored with archives) |

Required `aida-offsite-secrets` keys: `AIDA_OFFSITE_S3_BUCKET` (a bucket
separate from the live artifact bucket), `AIDA_OFFSITE_S3_PREFIX` (default
`postgres-backups`; relative POSIX path), `AIDA_OFFSITE_S3_REGION` (default
`us-east-1`), optional `AIDA_OFFSITE_S3_ENDPOINT_URL`,
`OFFSITE_BACKUP_ENCRYPTION_KEY` (base64 of exactly 32 random bytes), and
`AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY` (optional `AWS_SESSION_TOKEN`)
scoped only to the offsite bucket/prefix. The command intentionally reads no
database URL, JWT secret, or service token environment variables.

Bootstrap or update the dev/staging Secret through the existing secret flow
(the script preserves an existing key across `AIDA_FORCE=1` unless
`OFFSITE_BACKUP_ENCRYPTION_KEY` is explicitly supplied, validates the key
decodes to 32 bytes, never prints values, and writes files under a `mktemp -d`
directory removed on exit). Supply credential values from your approved
secret-handling environment rather than shell history or command arguments:

```bash
AIDA_NAMESPACE=ai-devsecops-staging \
AIDA_ENVIRONMENT=staging \
AIDA_BOOTSTRAP_OFFSITE=1 \
AIDA_OFFSITE_S3_BUCKET='<separate-offsite-bucket>' \
AIDA_OFFSITE_S3_PREFIX=postgres-backups \
AIDA_OFFSITE_S3_ENDPOINT_URL='<https://s3-compatible-endpoint>' \
./deploy/kubernetes/bootstrap-secrets.sh
```

Then add `../../components/offsite-backup` to the dev/staging overlay's
`components` list in a reviewed change (and digest-pin the rendered image as
usual). Run one bounded Job manually to validate:

```bash
kubectl create job --from=cronjob/aida-offsite-backup \
  -n ai-devsecops-staging aida-offsite-backup-manual
kubectl logs -n ai-devsecops-staging job/aida-offsite-backup-manual
```

What one pass does (`security-admin offsite-backup --archive-dir /backups
--scratch-dir /scratch`):

1. Selects all regular `aida-<name>.dump` archives in `/backups` in sorted
   order. It requires at least one archive and verifies every archive against
   its one-line `.sha256` sidecar before encrypting. A missing, truncated,
   corrupted, or mismatched archive fails that archive's accounting.
2. Encrypts client-side with AES-256-GCM in bounded chunks (format magic
   `AIDAOFFSITE1\n`, format name `aida-offsite-backup-v1`, fresh random
   salt/nonces, per-chunk AAD bindings; plaintext is never uploaded). The key
   comes only from `OFFSITE_BACKUP_ENCRYPTION_KEY` and is never written to the
   encrypted object, manifest, logs, or object metadata.
3. Uploads `<prefix>/<archive>.enc` and a JSON manifest
   `<prefix>/<archive>.json` (`format`, `archive`, `encryption:
   "AES-256-GCM-chunked"`, SHA-256 digests, and byte sizes) to the separate
   bucket, downloads both again, decrypts and verifies plaintext/ciphertext
   digests and sizes byte-for-byte without writing plaintext to disk. On
   failure it makes a best-effort deletion of both remote objects.
4. Prints a bounded JSON report (`scanned`, `uploaded`, `verified`, `failed`,
   `ok`, per-archive status and sanitized error category) and exits non-zero
   unless every scanned archive is verified. Unexpected client exceptions are
   reduced to exception type names so endpoints or request details are not
   echoed.

Operator retention/versioning guidance: enable versioning (and object lock /
immutability where available) on the offsite bucket, keep noncurrent versions
long enough to recover from accidental overwrite or deletion, and set
lifecycle expiration to match the approved evidence-retention and recovery
window. Do not expire offsite objects before the required restore horizon or
let the bucket lifecycle race the backup pass. Keep old encryption key
versions in the secret store for as long as archives encrypted with them must
remain readable; the format does not embed a key identifier, so replacing the
key without retaining the previous key makes older `.enc` objects
unrecoverable. Restrict bucket credentials to the offsite prefix/bucket and
apply provider-side encryption as an additional layer (not a substitute for the
client-side key).

The offsite path is disabled in production; production relies on the managed
PostgreSQL provider's automated backups, PITR, cross-region/offsite copies, and
separate key custody. Verify those provider controls outside this repository.

<a id="scratch-restore-drills"></a>
### Scratch restore drills and RPO/RTO

The opt-in `deploy/kubernetes/components/restore-drill` component proves an
archive is restorable without writing to the live database:

- `aida-restore-scratch` is an ephemeral single-replica PostgreSQL Deployment
  and ClusterIP Service backed only by `emptyDir` (no PVC, non-root UID/GID
  `70`, read-only root filesystem, probes, bounded temporary volumes) that
  holds no live data and can be recreated at will.
- NetworkPolicies allow the scratch database ingress only from
  `aida-restore-drill` pods on TCP 5432 and allow drill egress only to DNS and
  the scratch Service on TCP 5432. The drill has no path to the live PostgreSQL
  Service.
- The weekly `aida-restore-drill` CronJob (`43 4 * * 0` UTC, after the backup
  and offsite copy; `Forbid`; bounded deadline) selects the newest
  `aida-*.dump` from the read-only backup PVC and runs
  `security-admin restore-drill --archive "$latest" --rpo-target-seconds 86400
  --rto-target-seconds 3600`. It reads the live database URL from
  `aida-service-secrets` only so the command can reject collisions; it never
  restores into it. The scratch URL comes from
  `aida-restore-drill-secrets` key `AIDA_RESTORE_SCRATCH_DATABASE_URL`, with
  `POSTGRES_USER`/`POSTGRES_PASSWORD` used by the scratch PostgreSQL pod.

Bootstrap the scratch Secret with `AIDA_BOOTSTRAP_RESTORE_DRILL=1` (the script
generates a password unless supplied, requires a scratch database name matching
`aida_restore_drill_[a-z0-9_]{1,42}`, validates the user, and URL-encodes the
credentials). Then add `../../components/restore-drill` to a dev/staging
overlay in a reviewed change.

The drill command (`restore.py`) requires an explicit
`AIDA_RESTORE_SCRATCH_DATABASE_URL`; it refuses system databases, any scratch
database name not matching `aida_restore_drill_[a-z0-9_]{1,42}`, and any
scratch target whose database name or host/port collides with
`SECURITY_SERVICE_DATABASE_URL`. It validates that the archive verifies against
its `.sha256` sidecar, resolves the packaged single Alembic head, creates an
empty scratch database through the admin `postgres` database, runs
`pg_restore --exit-on-error --no-owner --no-privileges --clean --if-exists`
against the scratch target only, and verifies that the restored database has
exactly one Alembic `version_num` equal to the packaged head and non-empty
representative rows for `tenant`, `scan_job`, `findings`, and `evidence`
(plus artifact count). `--allow-empty-data` relaxes only the non-empty row
counts for an intentionally empty database; it never relaxes the revision or
archive checks. The scratch database is recreated per run and reset/dropped in
a `finally` block so failures do not leave data behind.

The bounded JSON report includes: `archive` and `archive_sha256`,
`backup_created_at` and `backup_created_at_source` (filename timestamp
`aida-YYYYMMDDTHHMMSSZ.dump` when parseable, otherwise the archive mtime),
`rpo_seconds`, `rpo_target_seconds`, `rpo_within_target`, `rto_seconds`,
`rto_target_seconds`, `rto_within_target`, `total_duration_seconds`,
`expected_alembic_revision`, `restored_alembic_revision`, `row_counts`,
`representative_rows_verified`, `scratch_database`, and
`scratch_cleaned_up`. RPO is the wall-clock age of the chosen archive at drill
start and RTO is the measured `pg_restore` duration; both targets must be
between 1 and 604800 seconds (defaults 86400 and 3600) and the command exits
non-zero if either target is exceeded or any verification fails. Tune the
targets only after the operator approves RPO/RTO; a failed drill must trigger
the restore-drill alert runbooks above, not a silent retry against live data.

Manual drill (diagnostic, one sequential Job): trigger a Job from the CronJob
while no scheduled run is active. Never mount or point a manual drill at the
live database. Production restore procedures are provider-managed, approved
separately, and tested in an isolated environment; this component is rejected
in production.

<a id="artifact-retention-component"></a>
### Opt-in artifact retention component

`security-admin prune-artifacts` remains an explicit operator command (see
[`phase4-service.md`](phase4-service.md#artifact-retention)). The opt-in
`deploy/kubernetes/components/artifact-retention` component schedules it in
dev/staging only and defaults to **dry-run**:

- CronJob `aida-artifact-retention` runs daily `23 5 * * *` UTC (after the
  backup and offsite copy), `concurrencyPolicy: Forbid`, with bounded deadline
  and history; it uses the service ConfigMap/Secret (`aida-service-config`,
  `aida-service-secrets`) and has no backup-PVC mount.
- Default args: `prune-artifacts --retention-days 30 --batch-size 200
  --dry-run`; the default metadata annotation is
  `security.aida.io/retention-mode: "dry-run"`.
- A `--tenant <slug>` filter is supported for a scoped pass; retention must be
  at least 1 day (component validator bounds 1-3650 days) and batch size must
  be 1-1000. A PostgreSQL advisory lock (`pg_try_advisory_lock`) serializes
  concurrent runs across pods; a locked pass records `status: "locked"` and
  exits successfully without deleting or failing. SQLite tests use a
  process-local lock.
- Each run records a `retention_runs` row (migration
  `4f7a2c9d1e03_add_retention_runs.py`) with start/finish, status, dry-run,
  tenant filter, window, batch size, counts/bytes, and sanitized error type.
  Batch deletes remove the object-store blob first and then the artifact row,
  committing per batch; a failed blob deletion increments `failed`, keeps the
  row for a later retry, marks the run failed, and makes the CLI exit non-zero.
  Dry-run counts matching candidate artifacts and bytes without deleting rows
  or blobs (the bounded output labels them "Would delete"); only expired
  `Artifact` rows/blobs are candidates and unexpired artifacts, evidence,
  findings, audit rows, and other tables remain intact.
- The API `/metrics` endpoint refreshes retention gauges from the latest
  completed non-locked pass:
  `security_artifact_retention_last_run_timestamp_seconds`,
  `security_artifact_retention_last_success_timestamp_seconds`,
  `security_artifact_retention_last_reported_artifacts`,
  `security_artifact_retention_last_deleted_bytes`,
  `security_artifact_retention_last_failed_deletions`,
  `security_artifact_retention_last_dry_run`, and
  `security_artifact_retention_last_run_failed`. All are `0` when no pass has
  run, so the default disabled overlay stays quiet.

No retention Job runs by default because the component is absent from every
overlay. Keeping it in dry-run reports candidates without deleting; live
deletion is an explicit reviewed change that requires all of these
preconditions:

1. A recent verified backup exists (with matching `.sha256` sidecar for
   dev/staging) and, in dev/staging, a scratch restore drill has succeeded
   within the drill window; confirm the archive includes the artifact metadata
   you intend to delete and that the object-store bucket is backed up
   consistently with PostgreSQL. (In production this Job is not installed;
   object-store lifecycle policies are provider-managed.)
2. The approved evidence-retention window has been reviewed against the
   tenant/audit requirements; confirm unexpired records and audit evidence must
   remain intact.
3. In a reviewed change to the component/overlay: remove `--dry-run`, set the
   CronJob annotation `security.aida.io/retention-mode: "live"`, and add
   `security.aida.io/retention-live-delete: "approved"`. The validator rejects
   live mode without the approval annotation or dry-run mode without the flag.
4. Run one sequential Job manually first and inspect the bounded report/counts
   and `retention_runs` row; confirm only expired artifacts were removed and
   unexpired records remain. Then restore the normal schedule if appropriate.

If failed deletions or a failed run occur, follow the
`artifact-retention-job-failed`, `artifact-retention-stale`, and
`artifact-retention-run-failed` runbooks above; do not delete rows or blobs
manually to silence an alert. Production uses provider-managed storage
lifecycle/retention and rejects this component.

<a id="api-scale-edge-protection"></a>
## API scaling and edge protection

### Ingress edge rate limits

Staging and production Ingresses apply conservative, operator-tunable
ingress-nginx rate limits (dev has no Ingress):

| Annotation | Staging | Production | Notes |
|---|---|---|---|
| `nginx.ingress.kubernetes.io/limit-rps` | `10` | `20` | Allowed requests per second per client IP per nginx instance |
| `nginx.ingress.kubernetes.io/limit-burst-multiplier` | `3` | `3` | Burst allowance multiplier (`limit-burst-multiplier`) |
| `nginx.ingress.kubernetes.io/limit-connections` | `20` | `40` | Concurrent connections per client IP per nginx instance |

Ingress-nginx has no per-Ingress annotation for the rejection status code:
`limit-req-status-code` and `limit-conn-status-code` are global controller
ConfigMap settings (default `503`), and the Ingress-specific spelling of these
two keys is ignored. As an operator prerequisite, set both to `"429"` in the
ingress-nginx controller ConfigMap so client throttling is distinguishable
from an upstream failure; the manifest validator rejects the misleading
Ingress annotation keys.

`limit-whitelist` is intentionally forbidden. `scripts/validate_manifests.py`
rejects missing, zero, negative, unlimited, non-integer, or out-of-range
values (`limit-rps`/`limit-connections` must be 1-1000,
`limit-burst-multiplier` 1-20), any `limit-whitelist` bypass, and status-code
annotations that ingress-nginx ignores. Tune these only in a reviewed overlay
change and keep the validator/test contract in sync.

These edge limits **complement, not replace** the per-process API limiter in
`security_py` (`RATE_LIMIT_REQUESTS`, `RATE_LIMIT_HOST_MULTIPLIER`,
`RATE_LIMIT_WINDOW_SECONDS`). The built-in limiter keys per API process
(credentials/cookies are hashed before use), so each API replica has its own
budget; ingress-nginx limits are also enforced per controller instance/client
IP, not as a single global quota. Neither is a substitute for the other:
edge limits protect ingress/connection resources and throttle abusive clients
before they reach the API, while the application limiter bounds per-credential
and per-host work even inside the cluster. Multi-replica ingress-nginx
controllers or a multi-node/HA ingress deployment need a shared edge limit
(for example, the cloud load balancer/WAF in front of ingress-nginx or a
reviewed ingress controller configuration that provides a shared quota) if a
cluster-wide per-client limit is required. Do not add Redis, a new stateful
dependency, or a second rate-limit store to this repository to approximate
shared state.

### Replica guidance and operator actions before scaling

Current overlay replicas: dev `aida-api=1`, `aida-worker=1`; staging
`aida-api=1`, `aida-worker=1`; production `aida-api=3`, `aida-worker=4` (with
topology spread, resource sizing, and PodDisruptionBudgets `minAvailable: 2`
for API and `maxUnavailable: 1` for worker). The worker claims queued jobs
with PostgreSQL `FOR UPDATE SKIP LOCKED` and bounded retries/visibility
timeouts, so multiple worker replicas are safe; API replicas are stateless
except for per-process limiter counters and metric counters.

Supported guidance: dev and staging are single-replica smoke/validation
environments; staging DR and scaling drills can briefly raise replicas for
verification but are not capacity environments. Production starts at 3 API / 4
worker replicas and should scale API replicas only for request concurrency or
CPU saturation and worker replicas for queue depth/age/scan concurrency, not
to exceed database connection capacity or scanner/object-store limits. There
is no Redis or new stateful dependency in this architecture; PostgreSQL is the
queue and coordination store.

Before any horizontal scaling change, the operator must:

1. Check database connection budget: each API/worker engine uses a SQLAlchemy
   pool of `pool_size=5` plus `max_overflow=10` per process, so add
   `(api_replicas + worker_replicas) * 15` potential connections plus
   migration/drill/admin sessions against the PostgreSQL provider's connection
   limit and proxy pool. Raise the database plan/connection budget or tune pool
   settings in a reviewed change before exceeding headroom.
2. Confirm the approved ingress/edge rate-limit path and the per-process
   limiter boundary above; understand that adding API replicas increases total
   in-cluster per-credential/host budget unless `RATE_LIMIT_REQUESTS` or the
   shared edge layer is adjusted deliberately. Multi-replica ingress
   controllers require shared edge limits as described above.
3. Verify `/metrics` auth and scrape configuration remain valid at the new
   replica count: API `/metrics` must require the bearer token
   (`SECURITY_SERVICE_METRICS_TOKEN` via `aida-service-secrets` and a mounted
   read-only Prometheus `credentials_file`), never expose inline credentials,
   and stay reachable only through the in-cluster Service and NetworkPolicy.
   Worker metrics are unauthenticated and private by design: keep them
   reachable only from namespace `monitoring` via `aida-worker-ingress` TCP
   `9101`, with no Ingress/NodePort/LoadBalancer, and ensure Prometheus scrapes
   every new pod through the Service. `/metrics` responses must stay bounded;
   scaling multiplies counter series by processes, so keep the scrape
   interval and retention tuned and never expose the endpoints publicly.
4. Verify cluster capacity (CPU/memory requests/limits, node autoscaling
   headroom, PVC/object-store throughput, scanner concurrency), that the
   production PDB still allows voluntary disruptions at the chosen replica
   count, and that the migration Job remains a single-run pre-sync job (never
   scale it). Apply changes only through a reviewed Git PR and manual sync for
   `aida-production`/`aida-policies-enforce`; never enable auto-sync or
   auto-merge.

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
production auto-sync) ship in `deploy/observability/rules/aida-alerts.yaml` with
runbooks below.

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


## Observability alert rules, SLIs, and tuning

Phase 6 work item 3 ships plain Prometheus-compatible rules in
`deploy/observability/rules/aida-alerts.yaml`, rule unit tests in
`deploy/observability/tests/aida-alerts.test.yaml`, and minimal scrape examples
in `deploy/observability/scrape/prometheus.yml`. See
[`deploy/observability/README.md`](../deploy/observability/README.md) for
portability (plain Prometheus or Prometheus Operator), the full SLI table, and
validation commands. No second monitoring stack is added by this repository.

The thresholds embedded in the expressions are operator-tunable starting
values, not production SLOs. Tune them in a reviewed change to the rule file,
update the matching synthetic test cases, run `promtool check rules` and
`promtool test rules`, and run `python scripts/validate_manifests.py` and the
observability unit tests. Alert annotations are static and deliberately avoid
templating or instance labels so raw PolicyReports, credentials, tokens, source
code, or prompts cannot be echoed into alert payloads. Alert delivery itself is
provided by the operator's Alertmanager/receiver; route `critical` and
`warning` notifications to owned channels and keep receiver credentials outside
Git. Prometheus must also include an `alerting.alertmanagers` entry pointing at
that Alertmanager: the shipped scrape example contains only scrape jobs, so a
deployment that omits the alerting block evaluates alerts but delivers none (as
the disposable-`kind` drill in
[`phase6-acceptance.md`](phase6-acceptance.md#disposable-kind-failure-injection-delivery-drill-2026-12-23)
confirmed before its temporary wiring was added).

The API metrics scrape uses bearer auth from the existing
`SECURITY_SERVICE_METRICS_TOKEN` flow via a mounted `credentials_file`; the
worker scrape has no auth or TLS by design and stays reachable only from the
`monitoring` namespace through `aida-worker-ingress`. API ingress NetworkPolicy
admits the `monitoring` namespace on pod port `8080`; never widen either policy
or expose worker metrics outside the monitoring path.

## Alert runbooks

Each alert label `runbook` and annotation `runbook_url` resolves to the
matching anchor below. All runbooks follow the same fields: symptom, query,
likely causes, safe mitigation, rollback and escalation, and recovery
verification. Never paste Secret values, tokens, Authorization headers, raw
PolicyReports, source code, or prompts into tickets, logs, or alert annotations.

<a id="runbook-api-unavailable"></a>
### Runbook: API metrics target unavailable (`AidaApiUnavailable`)

- **Symptom:** `AidaApiUnavailable` is firing: `up{job="security-api"}` has been `0` for 2 minutes, so Prometheus cannot scrape API `/metrics`.
- **Query:** `up{job="security-api"}` and the Prometheus target error for `security-api` (distinguish HTTP 401/404 from connection refused/timeout).
- **Likely causes:** API pods crash-looping or unready (failed migration, database/object-store outage, bad config), `/metrics` disabled or returning 401 because `SECURITY_SERVICE_METRICS_TOKEN` differs from the Prometheus credential file, or a NetworkPolicy/service/target mismatch for the `monitoring` namespace.
- **Safe mitigation:** Check `kubectl get pods -n ai-devsecops-<env> -l app.kubernetes.io/name=aida-api`, pod events, and bounded API logs; verify `/healthz` and `/readyz` inside the cluster. If the target reports 401, align the API Secret key and the Prometheus mounted credential file using the token rotation procedure below without printing either value. If the monitoring namespace label differs, fix the NetworkPolicy peer in a reviewed change rather than broadening the rule.
- **Rollback and escalation:** If the failure started after a rollout, roll back to the previous signed, attested digest with the reviewed rollback procedure. Escalate database/platform failures to the owning team; never auto-sync `aida-production` or bypass the promotion gate.
- **Recovery verification:** `up{job="security-api"} == 1` for at least 5 minutes, `/healthz` and `/readyz` succeed, `AidaApiUnavailable` clears, and queue gauges refresh without new `security_metrics_scrape_errors_total` increments.

<a id="runbook-api-metrics-refresh-errors"></a>
### Runbook: API metrics refresh errors (`AidaApiMetricsRefreshErrors`)

- **Symptom:** `AidaApiMetricsRefreshErrors` is firing: `security_metrics_scrape_errors_total{job="security-api"}` increased while `/metrics` still returns HTTP 200, so database-backed gauges are stale.
- **Query:** `increase(security_metrics_scrape_errors_total{job="security-api"}[10m])` and API logs for bounded "Unable to refresh queue metrics" errors.
- **Likely causes:** PostgreSQL unreachable, pool exhausted or saturated, credential rotation mismatch, schema/migration mismatch, or a long lock/outage on the API database connection.
- **Safe mitigation:** Check API readiness, database health/connections, recent Secret or migration changes, and bounded API logs (never print the DSN). Relieve load or restore database connectivity; if a new image is correlated, stop promotion. Do not treat `up == 1` as proof that queue metrics are fresh.
- **Rollback and escalation:** Roll back the recent image through the reviewed rollback procedure only after checking Alembic schema compatibility; if a breaking migration ran, restore a verified database backup first. Escalate database capacity/outage to the owning team.
- **Recovery verification:** `increase(security_metrics_scrape_errors_total{job="security-api"}[10m]) == 0` on subsequent scrapes, queue gauges update, and `AidaApiMetricsRefreshErrors` clears.

<a id="runbook-api-high-5xx-ratio"></a>
### Runbook: API 5xx ratio above threshold (`AidaApiHigh5xxRatio`)

- **Symptom:** `AidaApiHigh5xxRatio` is firing: more than 5% of API requests returned 5xx responses over 5 minutes, sustained for 5 minutes.
- **Query:** `sum(rate(security_http_requests_total{job="security-api",status=~"5.."}[5m])) / clamp_min(sum(rate(security_http_requests_total{job="security-api"}[5m])), 1e-9)`.
- **Likely causes:** Recent API regression, database/object-store outage, auth/signing configuration error, dependency timeout, or malformed traffic hitting an unhandled path.
- **Safe mitigation:** Use route/status aggregates (not raw requests or bodies) and bounded API logs to locate the failing endpoint. Check `/readyz`, database and object-store health, and recent rollouts. Fix configuration through the secret flow or revert the regression; never log Authorization headers, tokens, request bodies, or source code.
- **Rollback and escalation:** Roll back the correlated image to the previous signed digest via the reviewed rollback procedure (check migration compatibility first) and keep production promotion manual. Escalate platform/database faults if no deployment correlates.
- **Recovery verification:** 5xx ratio stays below 5% for at least 10 minutes, `AidaApiHigh5xxRatio` clears, and `/healthz`/`/readyz` plus normal scan API calls succeed.

<a id="runbook-api-high-latency"></a>
### Runbook: API p95 latency above threshold (`AidaApiHighLatency`)

- **Symptom:** `AidaApiHighLatency` is firing: p95 request latency across the API exceeded 0.5 seconds over 5 minutes, sustained for 10 minutes.
- **Query:** `histogram_quantile(0.95, sum by (le) (rate(security_http_request_duration_seconds_bucket{job="security-api"}[5m])))`.
- **Likely causes:** Database slow queries/locks or pool saturation, CPU throttling or insufficient replicas, object-store latency, scan burst, or a newly deployed regression.
- **Safe mitigation:** Inspect API and worker resource saturation, database latency/locks, and per-route latency aggregates. Offload or pause non-critical submissions only through an approved process, scale replicas with a reviewed change if capacity is the cause, and revert regressions. Avoid dumping request payloads or queries containing secrets.
- **Rollback and escalation:** If latency began with a rollout, roll back to the previous signed digest after confirming migration compatibility. Escalate database/platform performance issues with timing evidence; do not auto-sync production.
- **Recovery verification:** p95 remains below 0.5 seconds for 10 minutes, `AidaApiHighLatency` clears, and queue/worker throughput stays normal.

<a id="runbook-worker-unavailable"></a>
### Runbook: Worker metrics target unavailable (`AidaWorkerUnavailable`)

- **Symptom:** `AidaWorkerUnavailable` is firing: `up{job="security-worker"}` has been `0` for 2 minutes, so the private worker metrics endpoint cannot be scraped.
- **Query:** `up{job="security-worker"}` and the Prometheus target error for `security-worker`.
- **Likely causes:** Worker pods crash-looping/unready (database, object-store, scan tool, or config error), a NetworkPolicy label mismatch preventing the `monitoring` namespace from reaching TCP 9101, or the worker pod not listening on the metrics port.
- **Safe mitigation:** Check `kubectl get pods -n ai-devsecops-<env> -l app.kubernetes.io/name=aida-worker`, events, and bounded worker logs. Confirm `aida-worker-ingress` still admits only namespace `monitoring` on TCP 9101 and that the monitoring namespace carries the expected label. Never expose worker metrics with an Ingress, NodePort, LoadBalancer, or wider NetworkPolicy.
- **Rollback and escalation:** Roll back a correlated worker image with the reviewed rollback procedure, checking schema compatibility first. Escalate persistent crash causes (database/object store/credentials) to the owning team.
- **Recovery verification:** `up{job="security-worker"} == 1` for 5 minutes, `AidaWorkerUnavailable` clears, and worker completion/stale-job counters show active processing.

<a id="runbook-scan-queue-depth-high"></a>
### Runbook: Scan queue depth high (`AidaScanQueueDepthHigh`)

- **Symptom:** `AidaScanQueueDepthHigh` is firing: more than 100 jobs have been queued for at least 10 minutes.
- **Query:** `security_scan_queue_jobs{job="security-api",status="queued"}` (exported by the API metrics endpoint).
- **Likely causes:** Workers down or stalled, scan durations exceeding capacity, burst of submissions, database contention, or object-store/scanner failures reducing throughput.
- **Safe mitigation:** Check worker readiness, bounded worker failure logs, queue age, and API refresh errors. Restore failed workers, fix dependencies, or scale worker replicas through a reviewed overlay change. Do not delete queued job rows or bypass authorization to clear the queue.
- **Rollback and escalation:** If a recent worker image or configuration caused the stall, roll back to the previous signed digest via the reviewed rollback procedure. Escalate to capacity/platform owners with queue trend evidence; production sync remains manual.
- **Recovery verification:** Queued depth falls below 100 and stays there, oldest-job age trends down, `AidaScanQueueDepthHigh` clears, and workers complete scans normally.

<a id="runbook-scan-queue-growing"></a>
### Runbook: Scan queue growing (`AidaScanQueueGrowing`)

- **Symptom:** `AidaScanQueueGrowing` is firing: the queued-job gauge grew faster than 0.1 jobs/second over 15 minutes, sustained for 10 minutes.
- **Query:** `deriv(security_scan_queue_jobs{job="security-api",status="queued"}[15m])` plus queue depth and worker completion rates.
- **Likely causes:** Incoming submissions outpace worker throughput, workers are stalled or repeatedly failing, scans are slow or retrying, or a burst/scheduling change increased arrivals.
- **Safe mitigation:** Compare queue depth growth with worker `security_scan_attempts_total` outcomes and resource saturation. Restore stalled workers, fix the bottleneck, or scale workers via a reviewed change; rate-limit clients only through an approved product/security decision.
- **Rollback and escalation:** Roll back a correlated worker/API change with the reviewed rollback procedure. Escalate if growth continues despite healthy workers; never discard queued work without owner approval.
- **Recovery verification:** Queue growth is neutral or negative for 15 minutes, depth stabilizes below threshold, and `AidaScanQueueGrowing` clears.

<a id="runbook-scan-queue-oldest-job-high"></a>
### Runbook: Oldest queued scan job too old (`AidaScanQueueOldestJobHigh`)

- **Symptom:** `AidaScanQueueOldestJobHigh` is firing: the oldest queued scan job has waited more than 30 minutes, sustained for 5 minutes.
- **Query:** `security_scan_queue_oldest_seconds{job="security-api"}` and worker/recovery counter trends.
- **Likely causes:** A poison or long-running scan blocking ordering, workers stalled or absent, queue starvation, or stale locks awaiting recovery.
- **Safe mitigation:** Inspect bounded worker logs and failure counters for scan timeouts/errors, verify worker pods are processing and stale-lock recovery is active, and restore/scale workers via a reviewed change. Do not dump repository contents, prompts, or credentials from job records.
- **Rollback and escalation:** Roll back a correlated worker/API deploy with the reviewed rollback procedure. Escalate repeated poison-job behavior to the service owner for a bounded fix rather than deleting rows directly.
- **Recovery verification:** Oldest queued age falls below 1800 seconds for 5 minutes, jobs complete, and `AidaScanQueueOldestJobHigh` clears.

<a id="runbook-stale-jobs-recovered"></a>
### Runbook: Stale scan jobs recovered (`AidaStaleJobsRecovered`)

- **Symptom:** `AidaStaleJobsRecovered` is firing: `security_stale_jobs_recovered_total{job="security-worker"}` increased within 15 minutes, meaning expired locks were requeued or failed.
- **Query:** `increase(security_stale_jobs_recovered_total{job="security-worker"}[15m])` and worker pod restarts/completions.
- **Likely causes:** Worker crash or forced restart, scan exceeding the lock timeout, lost database connection, or node disruption.
- **Safe mitigation:** Check worker restart counts, events, bounded logs, and scan duration/resource usage. Restore healthy workers, adjust lock/timeout settings only with a reviewed code change, and confirm requeued jobs complete rather than looping.
- **Rollback and escalation:** If a new worker release increased crashes or timeouts, roll back to the previous signed digest via the reviewed rollback procedure. Escalate recurring recoveries to the worker owner with bounded timing evidence.
- **Recovery verification:** No further increase in `security_stale_jobs_recovered_total` over 15 minutes, workers stable, and `AidaStaleJobsRecovered` clears.

<a id="runbook-repeated-scan-failures"></a>
### Runbook: Repeated terminal scan failures (`AidaRepeatedScanFailures`)

- **Symptom:** `AidaRepeatedScanFailures` is firing: more than two terminal failed scan attempts were recorded in the last 30 minutes.
- **Query:** `sum(increase(security_scan_attempts_total{job="security-worker",outcome="failed"}[30m]))` and bounded worker error logs.
- **Likely causes:** Object-store or database outage, missing scanner tooling/dependency, invalid artifact configuration, malformed input, or a regressed worker image.
- **Safe mitigation:** Inspect bounded worker error messages and dependency health; fix credentials via the secret flow without printing them, or revert the regression. Do not log repository contents, source, prompts, or artifact data while debugging.
- **Rollback and escalation:** Roll back a correlated worker image through the reviewed rollback procedure after checking schema compatibility. Escalate dependency outages to platform owners.
- **Recovery verification:** No new failed attempts above the threshold over 30 minutes, successful scan completions resume, and `AidaRepeatedScanFailures` clears.

<a id="runbook-evidence-verification-failures"></a>
### Runbook: Evidence verification failures (`AidaEvidenceVerificationFailures`)

- **Symptom:** `AidaEvidenceVerificationFailures` is firing: at least one evidence signature/receipt verification reported `valid="false"` in the last 15 minutes.
- **Query:** `sum(increase(security_evidence_verifications_total{valid="false"}[15m]))` and bounded API verification error logs.
- **Likely causes:** Signing/trust configuration mismatch or rotation, corrupted or modified evidence/receipt, clock/certificate issues, or a regressed verifier.
- **Safe mitigation:** Treat affected evidence as untrusted and pause promotion. Check recent trust-material/signing changes and bounded verifier logs without printing keys or tokens. Do not disable verification or rewrite evidence; escalate to the security owner and preserve the records.
- **Rollback and escalation:** Revert a correlated configuration/image change through a reviewed PR; if key material is suspected compromised, follow incident response and rotate trust under security direction. Production enforcement remains manual.
- **Recovery verification:** No `valid="false"` increments for 15 minutes, a known-good signed artifact verifies successfully, `AidaEvidenceVerificationFailures` clears, and the promotion gate is re-run.

<a id="runbook-artifact-digest-mismatches"></a>
### Runbook: Artifact digest mismatch (`AidaArtifactDigestMismatches`)

- **Symptom:** `AidaArtifactDigestMismatches` is firing: at least one artifact download failed recorded digest verification in the last 15 minutes.
- **Query:** `sum(increase(security_artifact_digest_mismatches_total[15m]))` and bounded API download error logs.
- **Likely causes:** Object-store corruption or tampering, concurrent overwrite or partial upload, lifecycle/retention removing objects, wrong credentials accessing another bucket/path, or a storage client regression.
- **Safe mitigation:** Stop distributing or trusting affected artifacts; identify the scan/artifact through bounded metadata without dumping artifact contents. Verify object-store integrity, bucket/lifecycle settings, and recent storage configuration changes. Regenerate the artifact by re-running a reviewed scan.
- **Rollback and escalation:** Revert a correlated API/storage change via reviewed rollback or restore the object from a verified object-store backup only after security review. Escalate suspected tampering as a security incident and preserve audit records.
- **Recovery verification:** No new mismatches for 15 minutes, regenerated artifact digest matches the recorded digest, and `AidaArtifactDigestMismatches` clears.

<a id="runbook-kyverno-enforced-policy-failure"></a>
### Runbook: Kyverno enforced policy failure or error (`AidaKyvernoEnforcedPolicyFailure`)

- **Symptom:** `AidaKyvernoEnforcedPolicyFailure` is firing: an enforced (`Deny`) ValidatingPolicy or ImageValidatingPolicy produced a `fail` or `error` result in the last 15 minutes.
- **Query:** `sum(increase(kyverno_validating_policy_results_total{policy_validation_mode="Deny",result=~"fail|error"}[15m])) + sum(increase(kyverno_image_validating_policy_results_total{policy_validation_mode="Deny",result=~"fail|error"}[15m]))`.
- **Likely causes:** An operator or automation tried to admit a noncompliant or unverified image/workload, a policy CEL expression has a bug or missing context, or the Kyverno admission controller/webhook is unhealthy or erroring.
- **Safe mitigation:** Inspect Kyverno controller health and use the bounded PolicyReport summary from `scripts/check_policy_reports.py` or minimal `kubectl get` fields to identify the policy and resource kind/namespace. If a workload is genuinely noncompliant, fix the workload; if the policy is wrong, change it only through a reviewed PR. Never disable webhooks, switch enforcement to audit, or delete raw reports to silence the alert, and never paste raw PolicyReports or source into tickets.
- **Rollback and escalation:** Revert a correlated policy or controller change through a reviewed PR and let manual promotion apply it; escalate suspected bypasses to security. `aida-policies-enforce` stays manual, and `check_policy_reports.py` must pass before promotion.
- **Recovery verification:** No new enforced `fail`/`error` results for 15 minutes, Kyverno admission pods are healthy, the policy-report promotion gate passes, and `AidaKyvernoEnforcedPolicyFailure` clears.

<a id="runbook-kyverno-unexpected-admission-denial"></a>
### Runbook: Unexpected Kyverno admission denial (`AidaKyvernoUnexpectedAdmissionDenial`)

- **Symptom:** `AidaKyvernoUnexpectedAdmissionDenial` is firing: at least one admission request in an `ai-devsecops-*` namespace was denied in the last 15 minutes.
- **Query:** `sum(increase(kyverno_admission_requests_total{request_allowed="false",resource_namespace=~"ai-devsecops-.*"}[15m]))`, then inspect Kyverno admission logs for policy and resource kind/namespace.
- **Likely causes:** Policy blocking an unexpected or unauthorized change (unsigned image, privileged pod, mutable tag, missing attestation), a mis-scoped or regressed policy, or an error causing fail-closed denial.
- **Safe mitigation:** Identify the acting workload/operator and blocked policy from Kyverno events/logs using minimal fields. If the change is unauthorized, stop it and investigate; if the change is legitimate, fix the workload to satisfy policy or correct the policy through a reviewed PR. Do not add broad `exclude` rules or bypass the webhook.
- **Rollback and escalation:** Revert a correlated policy change via reviewed PR and manual sync; escalate unauthorized admission attempts to security. Never auto-sync `aida-production` or `aida-policies-enforce`.
- **Recovery verification:** No unexpected denials for the intended change, legitimate resources admit successfully, `AidaKyvernoUnexpectedAdmissionDenial` clears, and PolicyReports remain free of error results.

<a id="runbook-argo-app-out-of-sync"></a>
### Runbook: Argo CD Application out of sync (`AidaArgoAppOutOfSync`)

- **Symptom:** `AidaArgoAppOutOfSync` is firing: an Argo CD Application has reported `OutOfSync` for 15 minutes.
- **Query:** `max by (name, namespace, project) (argocd_app_info{sync_status="OutOfSync"}) == 1`, then review the bounded diff in Argo CD or `argocd app diff <app>`.
- **Likely causes:** Expected drift waiting for manual sync (`aida-production`, `aida-policies-enforce`), unsynced merged commit, manual cluster edits, controller reconciliation failure, or image digest mismatch.
- **Safe mitigation:** Review the diff against Git and promotion evidence. Non-production auto-sync apps should reconcile; investigate controller errors if they do not. For production/enforcement apps, run the promotion/preflight checks and sync manually only after approval. Never enable automated sync or prune to force convergence.
- **Rollback and escalation:** If the diff contains unsafe or unexplained drift, revert it through a reviewed Git PR and manual sync or restore the previous signed digest using the reviewed rollback procedure. Escalate unexplained cluster edits.
- **Recovery verification:** The Application reports `sync_status="Synced"` and healthy status for at least 15 minutes, the diff is empty or expected, and `AidaArgoAppOutOfSync` clears.

<a id="runbook-argo-sync-failed"></a>
### Runbook: Argo CD sync failed (`AidaArgoSyncFailed`)

- **Symptom:** `AidaArgoSyncFailed` is firing: a non-dry-run Argo CD sync finished in `Failed` or `Error` phase within 15 minutes.
- **Query:** `sum by (name, namespace, project) (increase(argocd_app_sync_total{phase=~"Failed|Error",dry_run!="true"}[15m])) > 0`, then inspect the Application sync operation/events.
- **Likely causes:** Invalid or schema-incompatible manifest, immutable Job conflict, RBAC/webhook denial, unreachable cluster, failed sync hook, or unavailable digest image.
- **Safe mitigation:** Read the bounded sync error and Kubernetes events; fix the manifest/configuration issue through a reviewed Git change. Verify the referenced image digest exists and is signed/attested. Do not force-sync blindly or disable pruning/webhooks to clear the error.
- **Rollback and escalation:** If a promotion or rollback sync caused the failure, correct or revert it via a reviewed PR and, for production, manual sync of the last known-good signed digest following the reviewed rollback procedure. Escalate cluster connectivity/controller faults.
- **Recovery verification:** A subsequent non-dry-run sync succeeds, `argocd_app_sync_total{phase="Succeeded"}` advances, Application health is good, and `AidaArgoSyncFailed` clears after the 15-minute window.

<a id="runbook-argo-app-degraded-or-unknown"></a>
### Runbook: Argo CD Application degraded or unknown (`AidaArgoAppDegradedOrUnknown`)

- **Symptom:** `AidaArgoAppDegradedOrUnknown` is firing: an Application has reported `Degraded` or `Unknown` health for 10 minutes.
- **Query:** `max by (name, namespace, project) (argocd_app_info{health_status=~"Degraded|Unknown"}) == 1`, then inspect Application resources/events and workload readiness.
- **Likely causes:** Crash-looping/unready pods, failed migration or bucket Jobs, missing Secret/config, dependency outage, or Argo CD unable to reach the cluster (Unknown).
- **Safe mitigation:** Identify the unhealthy resource from Application status and inspect bounded pod/Job events and logs. Fix configuration/dependencies through reviewed changes and the secret flow; never paste Secret values. If a recent rollout correlates, stop promotion.
- **Rollback and escalation:** Use the reviewed rollback procedure to restore the previous signed digest when a rollout regressed health; check Alembic compatibility first. Escalate cluster/controller connectivity or database failures; keep production manual.
- **Recovery verification:** Application health returns to `Healthy` for at least 10 minutes, workloads are ready, `AidaArgoAppDegradedOrUnknown` clears, and `/healthz`/`/readyz` pass.

<a id="runbook-argo-production-autosync-unexpected"></a>
### Runbook: Unexpected production or enforcement auto-sync (`AidaArgoProductionAutoSyncUnexpected`)

- **Symptom:** `AidaArgoProductionAutoSyncUnexpected` is firing immediately: `argocd_app_info` shows `autosync_enabled="true"` for `aida-production` and/or `aida-policies-enforce`.
- **Query:** `max by (name, namespace, project) (argocd_app_info{name=~"aida-production|aida-policies-enforce",autosync_enabled="true"}) == 1`.
- **Likely causes:** An unreviewed Application manifest change added `spec.syncPolicy.automated`, manual Argo CD UI/CLI edit, or compromised/unauthorized Argo CD access.
- **Safe mitigation:** Treat as a production-safety incident: immediately stop further promotion, inspect Argo CD audit logs and recent commits, and remove the automated sync policy through a reviewed Git change (or manual Argo CD edit only to stop automation, then reconcile from Git). Check whether any unintended sync already applied changes and review the diff. Rotate compromised Argo CD credentials through the owning team.
- **Rollback and escalation:** If unintended changes were synced, assess impact and restore the last known-good signed digest using the reviewed rollback procedure, including forward-only migration checks. Escalate to security/platform and keep `aida-production` and `aida-policies-enforce` manual.
- **Recovery verification:** Both Applications report `autosync_enabled="false"`, Git manifests contain no `automated` block for them, `scripts/validate_manifests.py` passes, audit findings are addressed, and `AidaArgoProductionAutoSyncUnexpected` clears.

<a id="runbook-postgres-backup-job-failed"></a>
### Runbook: PostgreSQL backup Job failed (`AidaPostgresBackupJobFailed`)

- **Symptom:** `AidaPostgresBackupJobFailed` is firing: a failed `aida-postgres-backup-*` Job started after the CronJob's last successful backup in `ai-devsecops-dev` or `ai-devsecops-staging`.
- **Query:** Rule expression using `kube_job_failed{condition="true"}` and `kube_job_status_start_time` compared with `kube_cronjob_status_last_successful_time`; inspect the Job's `Failed` condition (`BackoffLimitExceeded`/`DeadlineExceeded`) and bounded pod logs.
- **Likely causes:** PostgreSQL unavailable or credentials rotated, backup PVC full or unmounted, `pg_dump` error, NetworkPolicy blocking database access, or a bad backup image/script change.
- **Safe mitigation:** Check PostgreSQL health, backup Secret references without printing values, PVC capacity, and bounded backup logs (never include the database URL or password). Fix the root cause, then run a one-off backup Job from the CronJob (`kubectl create job --from=cronjob/aida-postgres-backup ...`) and confirm it completes and the dump is present in the PVC. Never delete the only verified backup or source data.
- **Rollback and escalation:** If a backup script/configuration change caused the failure, revert it through reviewed Git/PR; for production, provider-managed backups are outside this CronJob and failures must be escalated to the provider/owning team. Failed backups also require verifying restore procedure before relying on them.
- **Recovery verification:** A new backup Job completes, `kube_cronjob_status_last_successful_time` advances, `AidaPostgresBackupJobFailed` clears, and a retention/restore spot check confirms the archive is readable.

<a id="runbook-postgres-backup-stale"></a>
### Runbook: No successful PostgreSQL backup within the window (`AidaPostgresBackupStale`)

- **Symptom:** `AidaPostgresBackupStale` is firing: no successful `aida-postgres-backup` completion has been recorded for more than 27 hours (daily schedule plus 3 hours of grace) in `ai-devsecops-dev` or `ai-devsecops-staging`.
- **Query:** `time() - max by (namespace) (kube_cronjob_status_last_successful_time{...} or kube_cronjob_created{...}) > 97200`; also check `kubectl get cronjob/job -n <namespace>`, CronJob `suspend`, `lastScheduleTime`, and kube-state-metrics scrape health.
- **Likely causes:** CronJob suspended or mis-scheduled, repeated backup failures (see backup Job runbook), Kubernetes scheduler/controller issue, or kube-state-metrics scrape missing (the rule cannot evaluate stale series if the metric is absent).
- **Safe mitigation:** Inspect CronJob status, recent Jobs, events, and backup logs bounded; fix suspension/schedule/credentials/storage faults. If a manual catch-up is needed, run one reviewed one-off Job from the CronJob and confirm the archive; never fabricate success timestamps or skip a restore check.
- **Rollback and escalation:** Revert a correlated backup schedule/config change via reviewed PR. Escalate persistent scheduling/storage faults; in production verify provider-managed backup status in the provider console because this rule/Job is scoped to dev/staging.
- **Recovery verification:** A new backup completes, `lastSuccessfulTime` is recent (well within 27 hours), `AidaPostgresBackupStale` clears after 5 minutes, and the latest archive is verified readable.

<a id="runbook-postgres-backup-pvc-usage-high"></a>
### Runbook: PostgreSQL backup PVC usage high (`AidaPostgresBackupPvcUsageHigh`)

- **Symptom:** `AidaPostgresBackupPvcUsageHigh` is firing: the `aida-postgres-backups` PVC in `ai-devsecops-dev` or `ai-devsecops-staging` is more than 85% used for 15 minutes.
- **Query:** `kubelet_volume_stats_used_bytes / kubelet_volume_stats_capacity_bytes` for `persistentvolumeclaim="aida-postgres-backups"`, plus PVC capacity and file listing through a controlled maintenance pod.
- **Likely causes:** Old dumps not pruned, partial/failed dumps accumulating, retention misconfiguration, or PVC too small for the database size and retention window.
- **Safe mitigation:** List backup files and verify retention behavior in the backup Job. Remove only expired, non-latest dumps according to the documented retention policy after confirming the latest archive is valid; if capacity is still insufficient, increase the PVC size through a reviewed manifest change. Never delete the latest verified backup or run recursive deletes against the mount.
- **Rollback and escalation:** Revert a retention/backup-script change that caused accumulation via reviewed PR; escalate storage expansion if the storage class cannot grow. Verify backups remain restorable after cleanup.
- **Recovery verification:** PVC usage stays below 85% for 15 minutes, the latest backup is present and readable, `AidaPostgresBackupPvcUsageHigh` clears, and future backup Jobs continue to succeed.

<a id="runbook-offsite-backup-job-failed"></a>
### Runbook: Offsite encrypted backup copy Job failed (`AidaOffsiteBackupJobFailed`)

- **Symptom:** `AidaOffsiteBackupJobFailed` is firing: a failed `aida-offsite-backup-*` Job started after the CronJob's last successful verified offsite copy in `ai-devsecops-dev` or `ai-devsecops-staging`.
- **Query:** Rule expression using `kube_job_failed{condition="true"}` and `kube_job_status_start_time` compared with `kube_cronjob_status_last_successful_time`; inspect the Job condition and bounded pod logs (the CLI prints only a bounded JSON report with counts and error categories).
- **Likely causes:** Missing or invalid `aida-offsite-secrets` (`OFFSITE_BACKUP_ENCRYPTION_KEY` must decode to 32 bytes, S3 bucket/endpoint/region and credentials), unreachable or mis-scoped second bucket/prefix, missing or truncated archive or `.sha256` sidecar mismatch, egress NetworkPolicy/DNS denial, or object-store upload failure after encryption.
- **Safe mitigation:** Never print the encryption key, credentials, full environment, or archive contents; inspect Secret names/keys and Event messages only. Verify the source archive and sidecar on the backup PVC with `sha256sum -c` through a controlled pod, confirm `aida-offsite-secrets` was provisioned/updated through the managed secret flow or `AIDA_BOOTSTRAP_OFFSITE=1`, and check reachability of the separate bucket/prefix. The flow encrypts client-side with a key stored separately from the archive and deletes partial remote objects on failure; fix the cause, then run one sequential catch-up Job from the CronJob while no scheduled run is active and confirm the verified `.enc` plus manifest.
- **Rollback and escalation:** Revert a correlated component/secret/image change through a reviewed PR and secret rotation. Production does not install this Job and must use provider-managed backups/PITR with separately managed encryption keys; escalate object-store, key-custody, or credential faults to the owning team.
- **Recovery verification:** A new offsite Job completes, `lastSuccessfulTime` advances, `AidaOffsiteBackupJobFailed` clears, the remote `.enc` and manifest metadata match the verified plaintext digest and size, and a scratch restore drill from the latest verified archive still passes.

<a id="runbook-offsite-backup-stale"></a>
### Runbook: Offsite encrypted backup copy is stale (`AidaOffsiteBackupStale`)

- **Symptom:** `AidaOffsiteBackupStale` is firing: the `aida-offsite-backup` CronJob in `ai-devsecops-dev` or `ai-devsecops-staging` has not recorded a successful verified offsite copy for more than 27 hours (daily 03:47 UTC schedule plus 3 hours of grace).
- **Query:** `time() - max by (namespace) (kube_cronjob_status_last_successful_time{...} or kube_cronjob_created{...}) > 97200`; also inspect `kubectl get cronjob/jobs`, `suspend`, `lastScheduleTime`, and kube-state-metrics scrape health.
- **Likely causes:** Component not installed (the rule is silent because no series exist), CronJob suspended or mis-scheduled, repeated offsite Job failures (missing key/credentials, bucket outage, egress denial), source backup missing so no verified archive exists, or kube-state-metrics not scraped.
- **Safe mitigation:** Restore schedule/suspension and fix the underlying failure using the offsite Job runbook. Confirm a recent verified source backup exists before copying; if a manual catch-up is needed, run one sequential reviewed Job from the CronJob and verify bounded report output. Never fabricate success timestamps, upload unencrypted archives, or store the encryption key alongside the archive.
- **Rollback and escalation:** Revert a correlated schedule/component/config change through a reviewed PR. Production uses provider-managed backups and offsite copies; verify provider backup/copy status in the provider console and escalate failures to the provider/owning team.
- **Recovery verification:** `lastSuccessfulTime` is recent (well within 27 hours), `AidaOffsiteBackupStale` clears after 5 minutes, the remote encrypted object's manifest matches the verified archive SHA-256 and size, and the latest offsite copy is restorable in a scratch drill.

<a id="runbook-restore-drill-job-failed"></a>
### Runbook: Scratch restore drill Job failed (`AidaRestoreDrillJobFailed`)

- **Symptom:** `AidaRestoreDrillJobFailed` is firing: a failed `aida-restore-drill-*` Job started after the CronJob's last successful drill in `ai-devsecops-dev` or `ai-devsecops-staging`.
- **Query:** Rule expression using `kube_job_failed{condition="true"}` and `kube_job_status_start_time` compared with `kube_cronjob_status_last_successful_time`; inspect the Job condition and bounded pod logs for verification failures (never print database URLs, connection strings, credentials, or data rows).
- **Likely causes:** Latest archive truncated/corrupted or `.sha256` sidecar mismatch, restored Alembic revision differs from the packaged single head, missing representative rows for `tenant`/`scan_job`/`findings`/`evidence`, scratch PostgreSQL (`aida-restore-scratch` Deployment/Service/Secret) not ready or unreachable, live database target not rejected as expected, RPO age or RTO restore duration above targets, or the service image lacks `pg_restore`.
- **Safe mitigation:** Confirm the drill only targets the scratch database (`aida_restore_drill_*` on a host/port distinct from the live database) and that the live database was untouched. Inspect `aida-restore-drill-secrets` key names and scratch pod/Service readiness without printing values; list archives and verify `.sha256` sidecars through a controlled pod. If the archive is corrupt, preserve it for analysis, rely on the previous verified archive, and fix the backup path. If the scratch stack or NetworkPolicy is misconfigured, repair it and run one explicit manual drill Job from the CronJob with a bounded target; the drill drops/recreates the scratch database and resets it in `finally`. Do not point the drill at the live database or restore into it without an approved incident procedure.
- **Rollback and escalation:** Revert a correlated image/component/secret/NetworkPolicy change through a reviewed PR. Treat verified backup corruption or missing representative rows as a data-loss risk and escalate to the owning team; production restore is provider-managed and requires explicit approval, never this CronJob.
- **Recovery verification:** A new drill Job completes and reports one matching Alembic revision, representative row counts, and RPO/RTO within the configured targets; the scratch database is cleaned up, the live database remains untouched, `AidaRestoreDrillJobFailed` clears, and the latest verified archive is recorded as restorable.

<a id="runbook-restore-drill-stale"></a>
### Runbook: Scratch restore drill is stale (`AidaRestoreDrillStale`)

- **Symptom:** `AidaRestoreDrillStale` is firing: the `aida-restore-drill` CronJob in `ai-devsecops-dev` or `ai-devsecops-staging` has not recorded a successful verified drill for more than 8 days (weekly Sunday 04:43 UTC schedule plus 24 hours of grace).
- **Query:** `time() - max by (namespace) (kube_cronjob_status_last_successful_time{...} or kube_cronjob_created{...}) > 691200`; also inspect `kubectl get cronjob/jobs`, `suspend`, `lastScheduleTime`, the scratch PostgreSQL Deployment/Service, and kube-state-metrics scrape health.
- **Likely causes:** Component not installed (the rule stays silent because no series exist), CronJob suspended or mis-scheduled, repeated failed drills, scratch PostgreSQL or its Secret unavailable, or no recent verified archive to restore.
- **Safe mitigation:** Restore the schedule and scratch stack, fix the underlying drill failure using the restore drill runbook, and confirm a recent verified archive exists. Keep the drill isolated to the scratch database and run one sequential reviewed catch-up Job if needed; never shorten or bypass Alembic/row verification to make a drill pass.
- **Rollback and escalation:** Revert a correlated schedule/component change through a reviewed PR. Production restore testing is provider-managed and approved separately; escalate persistent archive or scratch platform faults to the owning team.
- **Recovery verification:** `lastSuccessfulTime` is within the 8-day window, `AidaRestoreDrillStale` clears after 5 minutes, a completed drill report shows matching Alembic revision and representative rows with RPO/RTO in target, and the live database remains untouched.

<a id="runbook-artifact-retention-job-failed"></a>
### Runbook: Artifact retention Job failed (`AidaArtifactRetentionJobFailed`)

- **Symptom:** `AidaArtifactRetentionJobFailed` is firing: a failed `aida-artifact-retention-*` Job started after the CronJob's last successful pass in `ai-devsecops-dev` or `ai-devsecops-staging`.
- **Query:** Rule expression using `kube_job_failed{condition="true"}` and `kube_job_status_start_time` compared with `kube_cronjob_status_last_successful_time`; inspect the Job condition, bounded Job logs, and the latest `retention_runs` row fields (status, dry_run, counts, error type) without dumping artifact paths or tenant data.
- **Likely causes:** Database or object store unavailable/credentials rotated, invalid retention flags or tenant slug, missing service image command, or an exception during a batch; a `locked` outcome exits successfully and records status `locked` rather than failing. Live deletions require a recent verified backup and restore drill before enabling.
- **Safe mitigation:** Keep the component in its dry-run default (`--dry-run`, `security.aida.io/retention-mode: "dry-run"`) until live deletion is explicitly approved. Use dry-run output to inspect candidate counts without deleting rows or blobs; fix connectivity/Secret references/config through the reviewed flow. Failed blob deletions keep their rows for retry; never delete rows or blobs manually to clear the failure. After a verified backup and successful restore drill, remove `--dry-run`, set the mode annotation to `"live"` and add `security.aida.io/retention-live-delete: "approved"` in a reviewed change, then run one sequential Job from the CronJob. Pruning only removes expired artifact rows/blobs and preserves unexpired records and audit evidence.
- **Rollback and escalation:** Stop the schedule or return it to dry-run through a reviewed PR if failures persist or unintended deletion is suspected; escalate data-integrity suspicions to security/data owners and restore only from a verified backup if required. Production does not install this Job and uses provider-managed storage lifecycle/retention.
- **Recovery verification:** A new Job completes with a bounded successful report, the latest `retention_runs` row records `status="succeeded"` with expected dry-run/live mode, `AidaArtifactRetentionJobFailed` clears, and unexpired artifacts plus audit evidence remain intact.

<a id="runbook-artifact-retention-stale"></a>
### Runbook: Artifact retention pass is stale (`AidaArtifactRetentionStale`)

- **Symptom:** `AidaArtifactRetentionStale` is firing: the `aida-artifact-retention` CronJob in `ai-devsecops-dev` or `ai-devsecops-staging` has not recorded a successful pass for more than 27 hours (daily 05:23 UTC schedule plus 3 hours of grace), so expired artifacts and blobs may accumulate.
- **Query:** `time() - max by (namespace) (kube_cronjob_status_last_successful_time{...} or kube_cronjob_created{...}) > 97200`; also inspect `kubectl get cronjob/jobs`, `suspend`, `lastScheduleTime`, `retention_runs` history, and kube-state-metrics scrape health.
- **Likely causes:** Component not installed (the rule stays silent because no series exist), CronJob suspended or mis-scheduled, repeated failing passes, API/database/object-store outage, or kube-state-metrics scrape gap.
- **Safe mitigation:** Restore the schedule and fix the underlying failure using the retention Job runbook. Keep the default dry-run mode until a recent verified backup and successful scratch restore drill exist and live deletion is approved in a reviewed change; run one sequential catch-up Job if needed and check bounded counts. Never force-delete rows/blobs or disable the run lock to clear a backlog.
- **Rollback and escalation:** Revert a correlated schedule/component/config change through a reviewed PR. Production uses provider-managed storage lifecycle/retention; verify lifecycle status in the provider console and escalate failures to the owning team.
- **Recovery verification:** `lastSuccessfulTime` is recent (well within 27 hours), `AidaArtifactRetentionStale` clears after 5 minutes, retention gauges/report counts reflect the completed pass, and only expired artifacts were candidates or deleted.

<a id="runbook-artifact-retention-run-failed"></a>
### Runbook: Recorded artifact retention pass failed (`AidaArtifactRetentionRunFailed`)

- **Symptom:** `AidaArtifactRetentionRunFailed` is firing: API `/metrics` gauges from the latest completed non-locked retention pass report `security_artifact_retention_last_run_failed == 1` or `security_artifact_retention_last_failed_deletions > 0` for 5 minutes.
- **Query:** `max by (job) (security_artifact_retention_last_run_failed{job="security-api"}) == 1` or `max by (job) (security_artifact_retention_last_failed_deletions{job="security-api"}) > 0`, plus bounded `retention_runs` fields and Job logs (never print object keys, database URLs, or credentials).
- **Likely causes:** Blob deletion failed after the row was kept for retry (object store unavailable, permissions/lifecycle conflict, bucket/prefix misconfiguration), database error during a batch, invalid runtime configuration, or a live pass interrupted mid-batch. Both gauges are `0` when no pass has run, so the default disabled/dry-run deployment stays silent.
- **Safe mitigation:** Do not manually delete rows or blobs. Inspect the latest failed row's error type and failed deletion count, fix object-store/database connectivity or configuration, and confirm the component mode (dry-run by default). Re-run dry-run first, then a single sequential live pass only if a recent verified backup and successful restore drill exist and live deletion is approved. Failed blob deletions left rows in place for the next pass.
- **Rollback and escalation:** Return the component to dry-run or stop its schedule via a reviewed PR if failures repeat; restore only from a verified backup if unintended deletion is suspected, and escalate data-integrity or object-store incidents to the owning team. Production does not install this Job and relies on provider-managed retention.
- **Recovery verification:** A completed retention pass updates `security_artifact_retention_last_run_failed` to `0` and `security_artifact_retention_last_failed_deletions` to `0`, `AidaArtifactRetentionRunFailed` clears after 5 minutes, and unexpired artifacts plus audit evidence remain intact.

<a id="runbook-policy-report-forwarder-job-failed"></a>
### Runbook: PolicyReport forwarder Job failed (`AidaPolicyReportForwarderJobFailed`)

- **Symptom:** `AidaPolicyReportForwarderJobFailed` is firing: a failed `aida-policy-report-forwarder-*` Job started after the CronJob's last successful forward in an `ai-devsecops-*` namespace.
- **Query:** Rule expression using kube-state-metrics Job failure/start and CronJob last-success timestamps; inspect `kubectl get cronjob/jobs`, bounded Job pod logs, and the failure condition.
- **Likely causes:** API unavailable/restarting, forwarder token expired or revoked (HTTP 401), tenant membership/role missing (403/404), network policy or DNS mismatch, malformed/duplicate report under `--strict`, or exceeded deadline.
- **Safe mitigation:** Use bounded Job logs/summaries (never print `AIDA_API_TOKEN`, Authorization headers, or raw PolicyReports). Check API health and the specific error: rotate/re-provision the forwarder credential through the documented rotation flow, restore tenant membership/permissions, or fix the malformed report source. Keep `--strict` enabled. Let the next schedule run or create one sequential diagnostic Job if no run is active.
- **Rollback and escalation:** Revert a correlated forwarder/secret/network policy change through reviewed Git and secret rotation. Escalate API/tenant faults; never widen NetworkPolicy egress or disable strict validation to make the Job pass.
- **Recovery verification:** A subsequent forwarder Job completes, `lastSuccessfulTime` updates, `AidaPolicyReportForwarderJobFailed` clears, and the dashboard/report index reflects current PolicyReports without duplicate rows.

<a id="runbook-policy-report-forwarder-stale"></a>
### Runbook: PolicyReport forwarding is stale (`AidaPolicyReportForwarderStale`)

- **Symptom:** `AidaPolicyReportForwarderStale` is firing: the `aida-policy-report-forwarder` CronJob has not recorded a successful completion for more than 20 minutes (four missed 5-minute schedules).
- **Query:** `time() - max by (namespace) (kube_cronjob_status_last_successful_time{...} or kube_cronjob_created{...}) > 1200`; check CronJob `suspend`, recent Jobs/events, API health, and kube-state-metrics scrape health.
- **Likely causes:** CronJob suspended or controller not scheduling, repeated forwarder failures (API down, token expired/rotated, RBAC), network policy issue, or a surface backlog after an API/credential outage. If kube-state-metrics is not scraped, the rule has no series and stays silent.
- **Safe mitigation:** Restore scheduling/API/credential health using the forwarder failure runbook. Backlog is safe because forwarding is idempotent by report identity and batches up to 100; let scheduled runs drain, or run one sequential manual diagnostic Job from the CronJob while no scheduled run is active, and verify bounded `created/updated/unchanged` JSON summaries. Never print raw reports or tokens.
- **Rollback and escalation:** Revert a correlated forwarder/token/network change via reviewed PR and secret flow. Escalate API/tenant issues; do not auto-sync production or disable `--strict`.
- **Recovery verification:** `lastSuccessfulTime` is within one schedule window, no recent failed Jobs, `AidaPolicyReportForwarderStale` clears, dashboard PolicyReport rows are current, and `scripts/check_policy_reports.py` reports no unexpected failures/errors.

<a id="runbook-ingress-tls-certificate-expiring"></a>
### Runbook: Ingress TLS certificate expiring soon (`AidaIngressTlsCertificateExpiring`)

- **Symptom:** `AidaIngressTlsCertificateExpiring` is firing: an ingress-nginx-monitored certificate for an `ai-devsecops-*` namespace expires within 14 days (or has already expired), where the controller exposes the metric.
- **Query:** `(max by (namespace, class, host, secret_name) (nginx_ingress_controller_ssl_expire_time_seconds{namespace=~"ai-devsecops-(dev|staging|prod)"}) - time()) < 14 * 86400`, plus the referenced TLS Secret metadata and controller logs.
- **Likely causes:** Certificate renewal automation failed (ACME/DNS challenge, cert-manager), manual TLS Secret not renewed, wrong Secret name/host, or clock/timezone mismatch.
- **Safe mitigation:** Check the certificate chain/expiry for the host and the renewal controller's events/orders, then renew or replace the TLS Secret through the approved secret flow and reload the ingress controller if needed. Never print private key material or Secret values. If the controller does not expose this metric, the alert stays silent, so keep an independent renewal check.
- **Rollback and escalation:** If a new certificate is invalid or serves the wrong host, restore the previous valid TLS Secret from secret management (without printing it) and escalate to DNS/ACME/platform owners.
- **Recovery verification:** The replacement certificate is valid for more than 14 days, serves the correct host chain, `nginx_ingress_controller_ssl_expire_time_seconds - time()` exceeds the threshold, and `AidaIngressTlsCertificateExpiring` clears after 10 minutes.


## Observability alert operations and token rotation

### Metrics token rotation

`SECURITY_SERVICE_METRICS_TOKEN` is the bearer token for the API `/metrics`
endpoint. The API reads it from Secret `aida-service-secrets` as environment
configuration at pod start; Prometheus reads the same value from its read-only
mounted `credentials_file`. To rotate without leaking the value:

1. Generate a new high-entropy token in the existing secret-management flow.
   For dev/staging, rerun `deploy/kubernetes/bootstrap-secrets.sh` with
   `AIDA_FORCE=1` (supply `AIDA_METRICS_TOKEN` through the approved secret
   handling process or let the script generate it internally); never pass the
   token as a command-line argument, commit it, or echo it. For production,
   update managed remote key `ai-devsecops/production/metrics-token`; External
   Secrets refreshes `aida-service-secrets` within its refresh interval.
2. Update the mounted Prometheus credential file from the same Secret (for
   example through the existing Prometheus Kubernetes secret/volume flow) and
   roll the API pods so they load the new environment value. Because Prometheus
   reads the credentials file per scrape, update both sides promptly to keep the
   401 gap short; `AidaApiUnavailable` requires 2 minutes of failed scrapes and
   should not fire for a normal rotation.
3. Verify the `security-api` target is `up` and `AidaApiUnavailable` /
   `AidaApiMetricsRefreshErrors` stay quiet. Do not diagnose auth failures by
   printing the Secret, environment, or Authorization header; inspect Prometheus
   target status and HTTP status only. If the token is suspected compromised,
   rotate immediately and review API/ingress audit logs (never log the token).

The forwarder credential (`AIDA_API_TOKEN`) rotation flow is documented in
[Forwarder credential](#forwarder-credential) above: update the managed remote
value in production or rerun `bootstrap-policy-report-forwarder.sh` in
dev/staging, verify the next forwarder Job, and revoke by removing tenant
membership or rotating signing configuration when immediate invalidation is
needed.

### Forwarding backlogs

PolicyReports stay in the cluster as the source of truth when the forwarder or
API is unavailable. The forwarder is idempotent (keyed by kind, namespace, and
name; up to 100 reports per batch) and returns bounded `created`, `updated`,
`unchanged`, and `skipped` counts. After restoring API health and credentials,
let the normal 5-minute schedule drain the backlog; if a diagnostic catch-up is
required, run one sequential Job from the CronJob while no scheduled Job is
active and watch bounded summaries. Do not parallelize manual Jobs, disable
`--strict`, dump raw PolicyReports, or paste tokens into logs. Confirm freshness
with the forwarder runbooks above and the promotion gate
`scripts/check_policy_reports.py` before promoting policy changes.

### Failed backups and restore expectations

Follow `postgres-backup-job-failed`, `postgres-backup-stale`, and
`postgres-backup-pvc-usage-high` above. A successful rerun is not enough: before
relying on a backup, verify the archive is readable (the backup Job writes and
verifies a `.sha256` sidecar) and that the restore drill/RPO/RTO approval
prerequisites are satisfied. The opt-in offsite-copy, scratch restore-drill, and
artifact-retention components have their own failure/staleness/failed-pass
runbooks above and are documented in
[Backup copies, offsite encryption, restore drills, and retention](#backup-offsite-copy).
Production uses provider-managed backups/PITR, offsite copies, and restore
tooling, so failures there are escalated to the provider and owning team rather
than handled by the dev/staging CronJobs. Never delete the only verified
backup, PVC data, offsite object, or source database while troubleshooting.

### Production rollback

When an alert implicates a recent rollout, use the reviewed rollback procedure
below to restore the previous signed, attested image digest through a reviewed
Git PR and manual Argo CD sync. Check Alembic forward-only compatibility first;
if an incompatible migration already ran, restore from a verified backup before
downgrading pods. Never enable auto-merge, never auto-sync `aida-production` or
`aida-policies-enforce`, and preserve all historical acceptance records.
