# Phase 5: Kubernetes and GitOps

This document covers the Phase 5 deployment path after the local Compose stack:
Kustomize overlays, Argo CD reconciliation, digest-pinned images, and Kyverno
audit-to-enforce promotion.

The local image and Compose workflow remains in
[`phase5-deployment.md`](phase5-deployment.md). Image signatures, attestations,
and verification commands are in
[`phase5-supply-chain.md`](phase5-supply-chain.md).

## What is deployed

| Layer | Path | Purpose |
|---|---|---|
| Kubernetes base | `deploy/kubernetes/base` | API, worker, migration Job, Services, hardened pod settings, and default-deny network policies |
| Environment overlays | `deploy/kubernetes/overlays/{dev,staging,production}` | Namespace, replica count, ingress, sizing, topology spread, and environment configuration |
| In-cluster data | `deploy/kubernetes/components/postgres`, `object-store` | Development and staging PostgreSQL (with nightly backups and `.sha256` sidecars) and S3-compatible artifact storage |
| Opt-in backup/DR/retention | `deploy/kubernetes/components/{offsite-backup,restore-drill,artifact-retention}` | Disabled by default dev/staging components (offsite encrypted copy, scratch restore drill, dry-run artifact retention); rejected in production |
| Managed secrets | `deploy/kubernetes/components/external-secrets` | Production `ExternalSecret` wired to the cluster's managed `ClusterSecretStore` |
| Argo CD | `deploy/argocd` | AppProject and Applications with automated non-production sync |
| Kyverno | `deploy/kyverno` | CEL policies for image provenance, digest pinning, pod security, and workload baseline; audit and enforce overlays |
| Policy tests | `deploy/kyverno/tests` | Compliant, unsigned, wrong-identity, mutable-tag, privileged, privileged-init, migration, Job/CronJob, missing-probe, and unlabeled fixtures (28 expectations) |
| PolicyReports | `scripts/forward_policy_reports.py` | Sanitized forwarding of Kyverno PolicyReports into the tenant-scoped dashboard API |
| Observability alerts | `deploy/observability` | Prometheus-compatible alert rules, `promtool` rule tests, minimal scrape examples, and operator-tunable SLI/runbook documentation |
| CI validation | `.github/workflows/ci.yml` `manifests` job | Kustomize build, structural policy checks, kubeconform, and Kyverno tests |
| Code scanning | `scripts/filter_sarif.py` | Uploads HIGH/CRITICAL Trivy results to code scanning while keeping full SARIF artifacts |

Development and staging use an in-cluster PostgreSQL StatefulSet and a
single-replica S3-compatible object store. The object store is
[VersityGW](https://github.com/versity/versitygw) with a POSIX backend; it gives
the API and worker shared artifact storage without a ReadWriteMany volume.
Development and staging also ship a nightly PostgreSQL backup CronJob that
writes verified custom-format dumps with `.sha256` sidecars to a dedicated PVC.
Production has no in-cluster database, object store, backup CronJob, or
optional DR/retention component: it expects a managed PostgreSQL endpoint and
an S3-compatible bucket, credentials from a managed secret store,
provider-managed database backups/PITR, provider offsite copies, and
provider-managed storage lifecycle/retention. The opt-in
`offsite-backup`, `restore-drill`, and `artifact-retention` components are not
included in any overlay by default and are rejected by the production preflight
and overlay validator. See
[`phase6-operations.md`](phase6-operations.md#backup-offsite-copy) for their
contracts and prerequisites.

MinIO was the original staging choice, but its public images now require
registry authentication. VersityGW is a maintained, S3-compatible drop-in for
the same interface; replace the image digest deliberately if your registry
mirror provides a supported MinIO build.

## Pinned image

All overlays pin the same signed `main` image by digest:

```text
ghcr.io/jesser0103/ai-devsecops@sha256:cbc91551b9ebca7e28db48cf4553cc5e9625ecd3f7cef5c9a13a941c6df4d0a3
```

That digest was published by the signed `main` workflow run
[`50072956930`](https://github.com/jesser0103/AI-DevSecOps/actions/runs/50072956930)
at commit `080f41c04ec7cc427665854e77aa5ed7818ef7f4` and verified with keyless
Cosign for the main-branch identity. Do not replace it with a floating tag. After a new `main` image is published,
the `promote-digest` workflow job (`scripts/promote_image_digest.py`) verifies
its Cosign signature and attestations and opens/updates one digest-bump pull
request updating `images[].digest` across all three overlays for human review;
see [`phase6-operations.md`](phase6-operations.md) for the promotion PR workflow,
live PolicyReport gate (`scripts/check_policy_reports.py`), production readiness
preflight (`scripts/check_production_readiness.py`), and reviewed rollback
procedure.

The Kyverno image policy requires:

- the Cosign keyless subject
  `https://github.com/jesser0103/AI-DevSecOps/.github/workflows/ci.yml@refs/heads/main`;
- the issuer `https://token.actions.githubusercontent.com`;
- a signed CycloneDX SBOM attestation;
- a signed SLSA provenance attestation whose builder is a run in this
  repository;
- a signed image security receipt
  (`https://ai-devsecops.dev/attestations/security-receipt/v1`) with schema
  `1.0`, decision `APPROVE`, an image reference matching the admitted digest,
  the main release workflow builder identity, and CycloneDX evidence;
- a `sha256` digest on the image reference.

The publish workflow creates, verifies, and Cosign-attests the image security
receipt as described in [`phase5-supply-chain.md`](phase5-supply-chain.md). The
pinned digest above carries the signed security receipt, CycloneDX SBOM, and
BuildKit provenance attestations, so the Kyverno receipt requirement is enforced
for the deployed digest and fixtures.

## Prerequisites

A cluster running Kubernetes 1.31 or newer needs:

1. Argo CD installed in the `argocd` namespace.
2. Kyverno 1.20 or newer installed with the `policies.kyverno.io/v1` CEL policy
   CRDs. Kyverno 1.20 no longer executes legacy `kyverno.io/v1`
   `ClusterPolicy` resources, so this repository uses `ValidatingPolicy` and
   `ImageValidatingPolicy`.
3. An ingress controller. The manifests assume the `ingress-nginx` namespace
   and a TLS secret per environment. The Ingresses force HTTPS redirects,
   enable HSTS with a one-year max-age (production also includes subdomains),
   bound body size and proxy timeouts, apply conservative per-client
   ingress-nginx rate/connection limits (staging `limit-rps: 10`,
   `limit-connections: 20`; production `limit-rps: 20`, `limit-connections: 40`,
   burst multiplier `3`), and pin the `nginx` IngressClass. Set the
   ingress-nginx controller ConfigMap `limit-req-status-code: "429"` and
   `limit-conn-status-code: "429"` so throttled responses return `429` instead
   of the controller default `503`; those are controller-global settings, not
   Ingress annotations. These edge limits complement, not replace, the
   per-process API limiter and are per controller instance/client IP, so
   multi-replica ingress controllers need a shared edge limit;
   `limit-whitelist` and ignored status-code annotations are rejected by the
   manifest validator. Configure the controller itself to offer TLS 1.2 and 1.3
   only; the TLS certificate/secret lifecycle and tuning/scale prerequisites
   remain operator-owned (see
   [`phase6-operations.md`](phase6-operations.md#api-scale-edge-protection)).
4. A default StorageClass for the development/staging PostgreSQL, object
   store, and backup PVCs.
5. A Prometheus-compatible scraper in the `monitoring` namespace if you want the
   policy-allowed metrics scrape path. API `/metrics` requires the generated
   `SECURITY_SERVICE_METRICS_TOKEN` bearer token mounted as a read-only
   Prometheus `credentials_file`; worker metrics stay unauthenticated and are
   restricted by `aida-worker-ingress` to namespace `monitoring` on TCP 9101
   (no Ingress/NodePort/LoadBalancer). Minimal scrape examples and alert rules
   for API, worker, and the prerequisite controllers are in
   [`deploy/observability/README.md`](../deploy/observability/README.md); every
   alert links to a runbook in
   [`phase6-operations.md`](phase6-operations.md#alert-runbooks). Replica
   guidance and pre-scaling checks (database connection budget, edge limits,
   metrics auth) are in
   [`phase6-operations.md`](phase6-operations.md#api-scale-edge-protection).
6. For production, External Secrets Operator (with the
   `external-secrets.io/v1` CRDs) and a `ClusterSecretStore` named `aida-secrets`
   backed by the organization's managed secret store.

The ingress hosts are placeholders:

| Overlay | Host | TLS secret |
|---|---|---|
| staging | `aida-staging.example.com` | `aida-staging-tls` |
| production | `aida.example.com` | `aida-production-tls` |

Replace the placeholder hosts with the real DNS names and provision the TLS
secrets before deploying to a real cluster. The API NetworkPolicy only admits
ingress from the `ingress-nginx` and `monitoring` namespaces and from
same-namespace `aida-policy-report-forwarder` pods on port 8080; patch the
namespace labels if your controller or scraper uses different names.

## Secrets

Do not commit Kubernetes Secrets. The manifests contain no plaintext `Secret`
objects; `scripts/validate_manifests.py` fails if one is added.

### Production: managed secret store

The production overlay includes `deploy/kubernetes/components/external-secrets`.
It declares two `ExternalSecret` resources in `ai-devsecops-prod` that sync
every hour from the cluster-scoped `ClusterSecretStore` `aida-secrets`:

`aida-service-secrets` maps the service credentials:

| Kubernetes Secret key | Remote key in the managed store |
|---|---|
| `SECURITY_SERVICE_DATABASE_URL` | `ai-devsecops/production/database-url` |
| `SECURITY_SERVICE_JWT_SECRET` | `ai-devsecops/production/jwt-secret` |
| `SECURITY_SERVICE_METRICS_TOKEN` | `ai-devsecops/production/metrics-token` |

`aida-policy-report-forwarder` maps the scheduled forwarder's tenant-scoped
credential and endpoint:

| Kubernetes Secret key | Remote key in the managed store |
|---|---|
| `AIDA_API_URL` | `ai-devsecops/production/policy-report-forwarder-api-url` |
| `AIDA_TENANT` | `ai-devsecops/production/policy-report-forwarder-tenant` |
| `AIDA_API_TOKEN` | `ai-devsecops/production/policy-report-forwarder-token` |

Create the managed secret values and the `ClusterSecretStore` before syncing
`aida-production`; External Secrets Operator owns the resulting Secrets and
refreshes them when the managed values rotate. Restart the Deployments after a
service credential rotation if the process reads environment variables only at
startup; the forwarder CronJob picks up its rotated Secret on the next run. See
[`phase6-operations.md`](phase6-operations.md) for the forwarder credential
TTL, rotation, and troubleshooting procedure. If production uses static S3
credentials, add `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` mappings to
`aida-service-secrets`; prefer IRSA or workload identity where the cluster
supports it.

### Development, staging, and fallback bootstrap

The bootstrap script creates the same secrets from environment variables or
generated values:

```bash
# Development or staging: create a PostgreSQL password and the service secret.
AIDA_NAMESPACE=ai-devsecops-staging \
AIDA_ENVIRONMENT=staging \
./deploy/kubernetes/bootstrap-secrets.sh
```

It is an idempotent manual fallback for environments without External Secrets
Operator and for initial bootstrap. A production fallback works the same way,
but do not use it alongside the `ExternalSecret` that owns
`aida-service-secrets`:

```bash
# Production: use the managed database URL and secret-managed credentials.
AIDA_NAMESPACE=ai-devsecops-prod \
AIDA_ENVIRONMENT=production \
AIDA_DATABASE_URL='postgresql+asyncpg://user:password@db.example.com:5432/aida' \
AIDA_JWT_SECRET='<at least 32 random characters>' \
./deploy/kubernetes/bootstrap-secrets.sh
```

The script is idempotent and refuses to overwrite an existing
`aida-service-secrets` unless `AIDA_FORCE=1` is set. In development and
staging it also creates `aida-object-store-secrets` and adds the matching
`AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` entries to
`aida-service-secrets`; the object store bucket initializer Job uses the same
credentials to create `aida-artifacts`. For production S3 access, prefer IRSA
or workload identity. If static credentials are unavoidable, set
`AIDA_AWS_ACCESS_KEY_ID`, `AIDA_AWS_SECRET_ACCESS_KEY`, and optionally
`AIDA_AWS_SESSION_TOKEN` before running the script.

Optional one-time tenant bootstrap after the API rollout:

```bash
AIDA_NAMESPACE=ai-devsecops-staging \
AIDA_BOOTSTRAP_TENANT=1 \
AIDA_TENANT_SLUG=demo \
AIDA_ADMIN_SUBJECT=demo-admin \
./deploy/kubernetes/bootstrap-secrets.sh
```

Create the namespace before the secret script runs. The overlays own the
namespace, so the safest order is to apply the namespace manifest, create the
secrets, and then let Argo CD adopt the namespace on its first sync. For
production with External Secrets Operator, create the managed secrets and the
`ClusterSecretStore` instead; the `ExternalSecret` is applied by Argo CD in
wave `-2`, before the migration Job.

## PostgreSQL backups

Development and staging include a backup CronJob and PVC in
`deploy/kubernetes/components/postgres`:

- `aida-postgres-backup` runs nightly at `02:17 UTC` with
  `concurrencyPolicy: Forbid`, a bounded deadline, and `backoffLimit: 2`;
- it runs `pg_dump -Fc`, verifies the archive with `pg_restore --list`, writes
  to `/backups` on the `aida-postgres-backups` ReadWriteOnce PVC, writes a
  one-line `aida-<timestamp>.dump.sha256` sidecar, and verifies it with
  `sha256sum -c`; a partial dump and sidecar are removed if the run fails
  before verification;
- expired `.dump` archives and their `.sha256` sidecars older than
  `BACKUP_RETENTION_DAYS` (default `7`) are pruned;
- the pod runs as UID/GID `999` with a read-only root filesystem, dropped
  capabilities, no service-account token, and reads the database password from
  `aida-postgres-secrets`;
- the backup pod carries `app.kubernetes.io/part-of: ai-devsecops`, so the
  application egress and PostgreSQL ingress policies cover it without opening a
  separate network path.

Trigger and inspect a backup:

```bash
kubectl create job --from=cronjob/aida-postgres-backup \
  -n ai-devsecops-staging aida-postgres-backup-manual
kubectl logs -n ai-devsecops-staging job/aida-postgres-backup-manual
kubectl get pvc aida-postgres-backups -n ai-devsecops-staging
```

Restore procedure (test it before relying on the backup):

1. Scale `aida-api` and `aida-worker` to zero in the target environment.
2. Start a temporary `postgres:16-alpine` pod that mounts the
   `aida-postgres-backups` PVC and `aida-postgres-secrets`, for example with
   `kubectl run` overriding the command to `sleep 3600`.
3. Inspect archives with
   `pg_restore --list /backups/aida-<timestamp>.dump`, then restore into the
   existing database (or a fresh database first for validation) with
   `pg_restore --clean --if-exists -h aida-postgres -U "$POSTGRES_USER" -d "$POSTGRES_DB" /backups/aida-<timestamp>.dump`.
4. Restart the API/worker deployments and verify `/readyz` plus a known
   finding or scan record.

Prefer the opt-in scratch restore drill for repeatable verification instead of
restoring into the live database: the scratch PostgreSQL Deployment/Service and
weekly CronJob restore the newest verified archive into an ephemeral database,
check the Alembic revision and representative rows, report RPO/RTO, and never
target the live database. Trigger a diagnostic drill Job through the CronJob
only after enabling `components/restore-drill` in a dev/staging overlay and
creating `aida-restore-drill-secrets`; do not point it at a live database. See
[`phase6-operations.md`](phase6-operations.md#scratch-restore-drills). Pair it
with the opt-in encrypted offsite copy component
([`phase6-operations.md`](phase6-operations.md#backup-offsite-copy)) and
dry-run-default retention component
([`phase6-operations.md`](phase6-operations.md#artifact-retention-component))
only after reviewing their prerequisites.

Production does not ship the CronJob, PVC, or optional DR/retention components.
Use the managed PostgreSQL provider's automated backups and point-in-time
recovery, provider offsite copy/key custody, document and approve RPO/RTO, and
run a provider restore drill before production acceptance. The overlay validator
and `scripts/check_production_readiness.py` fail if any in-cluster backup,
offsite-copy, restore-drill/scratch, or artifact-retention resource appears in
production.

## Deploy with Argo CD

Apply the AppProject and Applications once:

```bash
kubectl apply -k deploy/argocd
```

The Applications are:

| Application | Path | Sync policy |
|---|---|---|
| `aida-dev` | `deploy/kubernetes/overlays/dev` | automated, prune, self-heal |
| `aida-staging` | `deploy/kubernetes/overlays/staging` | automated, prune, self-heal |
| `aida-production` | `deploy/kubernetes/overlays/production` | manual |
| `aida-policies-audit` | `deploy/kyverno/overlays/audit` | automated, prune, self-heal |
| `aida-policies-enforce` | `deploy/kyverno/overlays/enforce` | manual |

The production workload and enforce-policy Applications are deliberately
manual. Promotion is a reviewed action, not a merge-to-main side effect.

Example staging flow:

```bash
kubectl apply -f deploy/kubernetes/overlays/staging/namespace.yaml
AIDA_NAMESPACE=ai-devsecops-staging AIDA_ENVIRONMENT=staging \
  ./deploy/kubernetes/bootstrap-secrets.sh
kubectl apply -k deploy/argocd
argocd app sync aida-staging
argocd app wait aida-staging --health
AIDA_NAMESPACE=ai-devsecops-staging AIDA_BOOTSTRAP_TENANT=1 \
  ./deploy/kubernetes/bootstrap-secrets.sh
```

Resources are ordered with Argo CD sync waves: the Namespace is applied first
(wave -3), then the service account, data Services, in-cluster PostgreSQL,
backup CronJob/PVC (development and staging) or managed-store `ExternalSecret`
(production), object store, and network policies (wave -2), then the migration
Job (wave -1), and finally the runtime ConfigMap, application Services, API,
worker, ingress, and disruption budget (wave 0). Argo waits for each wave to
become healthy, so a fresh staging install does not race the database. The
migration Job is a normal sync resource with `Force=true,Replace=true`, which
lets Argo recreate the completed immutable Job when the pinned image changes;
it has no TTL, so the completed Job remains as the deployment record. It reads
only the out-of-band `aida-service-secrets` Secret because the runtime
ConfigMap is applied in wave 0. The object-store bucket initializer is a
`PostSync` hook; it waits for the object store and recreates the bucket if
needed. In production, the `ExternalSecret` must sync before wave -1 or the
migration Job and API pods cannot start.

## Staging acceptance

Complete these checks before promoting the enforce overlay or the production
workload:

1. `kubectl get job -n ai-devsecops-staging` shows `aida-migrate` and
   `aida-object-store-bucket` completed.
2. `kubectl get deployment -n ai-devsecops-staging` shows `aida-api` and
   `aida-worker` available, and `kubectl get pods -n ai-devsecops-staging`
   shows every pod `Running` and `Ready`.
3. `kubectl get cronjob,pvc -n ai-devsecops-staging` shows
   `aida-postgres-backup` and `aida-postgres-backups`; a manual Job completes
   and leaves a non-empty archive on the PVC.
4. The `aida-good` fixture is admitted and all four policies report `pass` for
   it.
5. The unsigned, wrong-identity, mutable-tag, privileged, privileged-init, and
   unlabeled fixtures are admitted in staging, and their PolicyReports contain
   failures for the expected policies. The unlabeled negative fixture proves
   dropping the `app.kubernetes.io/part-of` label does not bypass any policy.
6. Forward a staging PolicyReport with `scripts/forward_policy_reports.py` and
   confirm the sanitized result appears in the tenant dashboard.
7. After applying the enforce overlay, the same violating fixtures are rejected
   in `ai-devsecops-prod`, while the signed `aida-good` fixture is admitted.

Record the policy names, fixture resources, digest, and report results with the
release evidence. A worked run from a disposable cluster is recorded in
[`phase5-acceptance.md`](phase5-acceptance.md).

## Audit first, then enforce production

The audit overlay installs the four policies against
`ai-devsecops-dev` and `ai-devsecops-staging` with
`validationActions: [Audit]` and `failurePolicy: Ignore`, so policy failures are
reported and verification errors do not block admission. The enforce overlay
targets only `ai-devsecops-prod`, uses `validationActions: [Deny]`, and sets
`failurePolicy: Fail` so production fails closed.

Policies match namespaces with a CEL `matchConditions` expression and do not
use an `objectSelector` or other workload-label selector. A pod cannot bypass
validation by dropping `app.kubernetes.io/part-of` or changing its labels. The
digest-pinned image-reference policy allows only the signed
`ghcr.io/jesser0103/ai-devsecops` service image and the explicitly approved
PostgreSQL and VersityGW base images.

Review the audit reports:

```bash
kubectl get validatingpolicy,imagevalidatingpolicy
kubectl get policyreport -n ai-devsecops-staging -o wide
kubectl get policyreport -n ai-devsecops-staging -o yaml
```

Exercise the audit path with the fixtures:

```bash
kubectl apply -f deploy/kyverno/tests/resources/good.yaml
kubectl apply -f deploy/kyverno/tests/resources/wrong-identity.yaml
kubectl apply -f deploy/kyverno/tests/resources/unsigned.yaml
kubectl apply -f deploy/kyverno/tests/resources/mutable-tag.yaml
kubectl apply -f deploy/kyverno/tests/resources/privileged.yaml
kubectl apply -f deploy/kyverno/tests/resources/privileged-init.yaml
kubectl apply -f deploy/kyverno/tests/resources/unlabeled.yaml
kubectl apply -f deploy/kyverno/tests/resources/unlabeled-good.yaml
```

In staging, the violating pods are admitted because the policies are in Audit
mode, and their PolicyReports contain failures. The `good.yaml` pod uses the
signed digest and passes all four policies. The `wrong-identity.yaml` fixture is
signed by the old feature-branch workflow, so it fails the keyless identity
check. The `unsigned.yaml` fixture uses an unsigned tag. The `privileged.yaml`
fixture omits the restricted security settings and requests `SYS_ADMIN`.
`privileged-init.yaml` hides the same violations in an init container. The
`unlabeled.yaml` fixture omits the ownership and part-of labels and is still
evaluated and failed by the namespace-scoped policies; `unlabeled-good.yaml`
uses the approved digest and passes image provenance, image reference, and pod
security, and fails only the workload-baseline label requirement. The
`backup-cronjob.yaml`, `bucket-job.yaml`, and `job-pod.yaml` fixtures omit probes
because Job and CronJob workloads are exempt from the long-running-service
probe rule; `missing-probes.yaml` confirms a standalone long-running Pod without
probes still fails that rule. These four batch and probe fixtures are exercised
by the Kyverno CLI test suite rather than applied to the cluster. The suite has
28 expected results across these fixtures and both modes.

After the reports are reviewed and the staging acceptance check has passed,
promote the same rules to production:

```bash
argocd app sync aida-policies-enforce
argocd app sync aida-production
argocd app wait aida-production --health
```

Production enforcement now denies the same fixtures. Replace the namespace in
the fixture before applying it to production, for example:

```bash
sed 's/ai-devsecops-staging/ai-devsecops-prod/' \
  deploy/kyverno/tests/resources/privileged.yaml | kubectl apply -f -
```

Expected admission failures:

| Fixture | Policy that blocks it in production |
|---|---|
| `unsigned.yaml` | image signature, SBOM/provenance, and digest-pinned image reference |
| `wrong-identity.yaml` | keyless signer identity |
| `mutable-tag.yaml` | digest-pinned image reference and digest verification |
| `privileged.yaml` | restricted pod security |
| `privileged-init.yaml` | restricted pod security (init container) |
| `unlabeled.yaml` | digest-pinned image reference, restricted pod security, and workload baseline |
| `unlabeled-good.yaml` | workload baseline (missing owner/data-classification labels) |
| `good.yaml` | admits successfully |

The production namespace also sets
`pod-security.kubernetes.io/enforce: restricted`. Kyverno enforcement is
defense in depth alongside Pod Security Admission. Development and staging set
only the `audit` and `warn` Pod Security labels so a violating fixture can be
admitted and reported instead of being stopped before Kyverno evaluates it.

## PolicyReport forwarding to the dashboard

Kyverno PolicyReports remain the raw admission evidence. To make them visible
in the service dashboard, forward them into the tenant-scoped API:

```bash
kubectl get policyreport -n ai-devsecops-staging -o json \
  | python scripts/forward_policy_reports.py \
      --api-url http://127.0.0.1:8080 \
      --tenant demo \
      --namespace ai-devsecops-staging \
      --token "$AIDA_API_TOKEN"

# Validate normalization without sending anything.
kubectl get policyreport -n ai-devsecops-staging -o json \
  | python scripts/forward_policy_reports.py --tenant demo \
      --namespace ai-devsecops-staging --dry-run
```

The forwarder accepts PolicyReport, ClusterPolicyReport, bare lists, or
Kubernetes `List` JSON from stdin or files. It:

- validates report names, namespaces, policy/rule names, result values, and
  bounded lengths; drops raw report metadata, labels, and rule properties;
- strips control characters, collapses whitespace, caps messages at 2,000
  characters, and caps 500 results per report;
- deduplicates reports by kind/namespace/name, optionally filters by
  `--namespace`, and batches up to 100 reports per request;
- posts to `/api/v1/tenants/{tenant}/policy-reports/ingest` with a bearer token
  requiring `POLICY_REPORT_WRITE` (reads require `POLICY_REPORT_READ`), and
  prints a JSON summary with loaded/forwarded/created/updated/unchanged/skipped
  counts;
- fails non-zero on API errors, HTTP failures, or invalid input. `--timeout`
  bounds each request; reruns are idempotent upserts.

The service stores normalized reports in PostgreSQL, exposes
`GET /api/v1/tenants/{tenant}/policy-reports` and
`GET /api/v1/tenants/{tenant}/policy-reports/{report_id}`, and adds policy
report counts, namespaces, and up to 20 open violations to the dashboard
response/template. Keep the raw PolicyReports and your signed receipts as the
historical system of record; forwarding is a dashboard convenience and preserves
the audit trail.

Development, staging, and production overlays also deploy the scheduled
in-cluster forwarder (`aida-policy-report-forwarder`). Its credential
bootstrap/rotation flow, TTL handling, NetworkPolicy prerequisites, failure
triage, and log-safety rules are documented in
[`phase6-operations.md`](phase6-operations.md).

## CI validation

The `manifests` job runs on every pull request and on `main`:

1. `kustomize build` for all three Kubernetes overlays, both Kyverno overlays,
   and the Argo CD kustomization;
2. `scripts/validate_manifests.py`, which enforces digest pinning, pod
   hardening, backup CronJob/PVC contracts, ingress TLS/HSTS/timeout bounds,
   network policies (including the metadata-address exclusion), namespace-only
   Kyverno scoping with no `objectSelector`, keyless identity, SBOM/provenance/
   image-receipt attestation requirements and receipt predicate checks,
   production `ExternalSecret` wiring, no plaintext Secret manifests, and
   manual production promotion;
3. `kubeconform -strict` against Kubernetes 1.31 schemas for the workload
   overlays, with the External Secrets CRD schema pinned to a CRDs-catalog
   commit;
4. `kyverno test deploy/kyverno/tests --require-tests` for the 28 policy
   expectations.

The `publish-image` job depends on `manifests` in addition to the quality,
service, custom-scan, supply-chain, and container jobs. A manifest or policy
regression cannot publish a new signed image.

Trivy emits SARIF at all severities. `scripts/filter_sarif.py` writes a
HIGH/CRITICAL-only copy for GitHub code scanning uploads, while the complete
`trivy-image.sarif`, `trivy-config.sarif`, and `trivy-results.sarif` files stay
attached as workflow artifacts and are fed into receipts unchanged.

Code-scanning alerts are triaged with these rules:

- A HIGH/CRITICAL image alert with an available Debian fixed version is
  remediated by rebuilding the signed `main` image; `docker/service.Dockerfile`
  applies Debian security upgrades before installing clone tooling. Do not
  dismiss fixable alerts.
- An image alert with no fixed version is reviewed against package
  reachability and the container compensating controls (non-root UID/GID,
  read-only root filesystem, dropped capabilities, seccomp, restricted egress).
  If it remains unfixed upstream, dismiss it as `won't fix` with a comment
  naming the package and CVE, the triage date, the review trigger (base-image
  refresh), and the controls relied on. The complete SARIF artifact remains
  available for periodic review.
- Alerts in the custom scanner, supply-chain, and configuration categories are
  actionable and enforced by the `quality`, `supply-chain`, `custom-scan`, and
  `container` jobs rather than dismissed.
- Stale alerts from removed files or filtered-out severities are closed by the
  next filtered upload from `main`; do not dismiss them manually.

## Operational notes

- NetworkPolicy allows DNS, in-cluster PostgreSQL, the in-cluster object
  store, and outbound `443`/`22` to public addresses, excluding private ranges
  and the cloud metadata range `169.254.0.0/16`. Production additionally
  patches `10.0.0.0/8` access for managed PostgreSQL (`5432`) and S3 (`443`).
  Replace those placeholder CIDRs with the actual endpoint ranges; never widen
  them to `0.0.0.0/0` and do not add ports beyond `5432` and `443` without
  review. The validator enforces these bounds.
- The API and worker run as UID/GID `65532`, with a read-only root filesystem,
  `RuntimeDefault` seccomp, all capabilities dropped, and no service-account
  token mounted.
- `/tmp` is an `emptyDir`; the worker workspace and checkout volumes are
  `emptyDir` with size limits. The worker can clone repositories over the
  allowed egress paths.
- Development and staging run the nightly PostgreSQL backup CronJob described
  above. It writes verified archives and matching `.sha256` sidecars on a
  cluster PVC; the opt-in `offsite-backup`, `restore-drill`, and
  `artifact-retention` components are not included by default and require
  operator-provisioned secrets, a separate offsite bucket/key, and approved
  RPO/RTO and retention policy (see
  [`phase6-operations.md`](phase6-operations.md#backup-offsite-copy)). The
  object-store bucket initializer only creates the bucket; it does not
  configure versioning, lifecycle, replication, or backups. Production relies
  on managed provider backups, PITR, offsite copies, and lifecycle retention.
- Staging/production ingress-nginx limits and the per-process API limiter are
  enforced per controller instance or process, not as one global quota;
  multi-replica ingress controllers or API deployments need a shared edge
  limit, and production remains manual-sync. API `/metrics` requires the
  bearer token via a read-only Prometheus `credentials_file`; worker metrics
  stay private to `monitoring` through `aida-worker-ingress`. Recheck
  metrics authorization and PostgreSQL connection headroom before scaling;
  see
  [`phase6-operations.md`](phase6-operations.md#api-scale-edge-protection).
- Rotate the JWT secret, database password, and object-store credentials
  through the managed secret store (production) or by rerunning the bootstrap
  script with `AIDA_FORCE=1` during a maintenance window (development/staging),
  then restart the Deployments. External Secrets Operator refreshes the Secret
  from the managed store; the bootstrap script intentionally does not rotate
  existing secrets.
- The production S3 bucket must allow the service identity to read and write
  artifact keys. The database must be reachable from the cluster and must use
  TLS if it crosses an untrusted network.
- Code scanning shows HIGH/CRITICAL Trivy results only; use the full SARIF
  artifacts and receipts for lower-severity triage and historical evidence.
