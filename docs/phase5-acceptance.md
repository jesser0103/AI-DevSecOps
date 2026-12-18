# Phase 5 acceptance record

This record captures a disposable-cluster run of the Phase 5 deployment
manifests. It complements the reproducible checks in
[`phase5-kubernetes.md`](phase5-kubernetes.md); it is not a substitute for the
`manifests` CI job.

## Environment

| Component | Version |
|---|---|
| Kubernetes | v1.31.0 (kind v0.33.0, one control-plane node) |
| Kustomize | v5.8.3 |
| Kubeconform | v0.8.0 |
| Kyverno | v1.20.0 |
| Argo CD | v2.13.0 (chart 7.7.0) |
| External Secrets Operator | v2.15.0 (chart 2.15.0) |
| ingress-nginx | controller v1.15.1 |

The signed `main` image used for the original disposable-cluster acceptance
run is
`ghcr.io/jesser0103/ai-devsecops@sha256:ec7af68ba15f35e00f45437b3137e480596fcb28fbb3695d7d013f5aa9f877d1`.
The currently pinned `main` image
`ghcr.io/jesser0103/ai-devsecops@sha256:cbc91551b9ebca7e28db48cf4553cc5e9625ecd3f7cef5c9a13a941c6df4d0a3`
was published by `main` CI run
[`50072956930`](https://github.com/jesser0103/AI-DevSecOps/actions/runs/50072956930)
and is pinned in the three overlays and positive fixtures. It carries the
signed image security receipt, CycloneDX SBOM, and BuildKit provenance
attestations and is covered by the updated Kyverno tests and manifest
validator. The previous pin
`sha256:6797418d4e8f9ddf544fba2d4a93c3d2538bcbe7cc9b21c21156e44c97145b31`
was published by run
[`50043722828`](https://github.com/jesser0103/AI-DevSecOps/actions/runs/50043722828)
and used for the 2026-12-17 live acceptance run; its predecessor main pin
`sha256:f3c09ab700285305aee95097787d3d5e84c302b6206618033539da591f693c44`
passed the same live Kyverno policy tests and production admission checks.
Registry access was restored before the production admission checks, so `good`
and `wrong-identity` were evaluated against GHCR. The staging runtime replay
used locally tagged copies of the service, PostgreSQL, and VersityGW images;
the committed overlays remain digest-pinned. The local acceptance cluster ran
the Kyverno v1.20.0 Docker Hub mirror images (`sourcemation/*:1.20.0`); those
mirror images lacked a CA bundle and pointed `HOME` at read-only `/nonexistent`,
so the disposable controllers were given the node CA bundle and a writable
sigstore cache path. No repository manifest was changed.

## Static validation

- `python scripts/validate_manifests.py` passes for `dev`, `staging`,
  `production`, `kyverno/audit`, `kyverno/enforce`, and `argocd`. The validator
  also enforces managed-secret wiring, PostgreSQL backup manifests, ingress
  TLS/HSTS/timeout bounds, NetworkPolicy metadata exclusions, and the Kyverno
  namespace-only scoping contract.
- `kustomize build` plus `kubeconform -strict` against Kubernetes 1.31 (with the
  External Secrets CRD schema pinned to a CRDs-catalog commit): 21/21 valid
  resources in `dev`, 22/22 in `staging`, and 16/16 in `production`.
- `kyverno test deploy/kyverno/tests --require-tests`: 24/24 expectations across
  the original six fixtures plus the `unlabeled` and `unlabeled-good` fixtures
  and the migration fixture, including the signed image security receipt
  attestation on the pinned digest. The label-bypass removal checks passed
  locally with an isolated `DOCKER_CONFIG`; the two new fixtures prove dropping
  `app.kubernetes.io/part-of` or other labels no longer skips any policy.
  `wrong-identity` fails verification because its keyless certificate SAN is
  `https://github.com/jesser0103/AI-DevSecOps/.github/workflows/ci.yml@refs/heads/phase5/containerize`
  instead of the required `refs/heads/main` identity.
- CI run
  [`49780055079`](https://github.com/jesser0103/AI-DevSecOps/actions/runs/49780055079)
  passed `quality`, `service`, `custom-scan`, `supply-chain`, `manifests`,
  `container`, and `build`. `manifests` runs the deployment contract
  validator, Kustomize renders, kubeconform strict validation, and the
  Kyverno tests.
- The Trivy repository scan skips `deploy/kyverno/tests/resources` because
  those fixtures intentionally violate pod security to exercise the admission
  policies. All other repository findings remain enforced at HIGH/CRITICAL.
- Local Trivy configuration scans of `deploy/kubernetes` at HIGH/CRITICAL
  reported zero findings after adding the ExternalSecret and backup
  manifests.

## Audit acceptance

The audit overlay was applied to the cluster. All four policies became
`Ready`. The original six fixtures were admitted to `ai-devsecops-staging`,
whose Pod Security labels are `audit` and `warn`, so Kyverno could evaluate
them without Pod Security blocking admission first.

PolicyReports from the run:

| Fixture | Provenance | Image reference | Pod security | Workload baseline |
|---|---|---|---|---|
| `good` | error (registry) | pass | pass | pass |
| `wrong-identity` | error (registry) | pass | pass | pass |
| `unsigned` | fail | fail | pass | pass |
| `mutable-tag` | fail | fail | pass | pass |
| `privileged` | error (registry) | pass | fail | fail |
| `privileged-init` | error (registry) | pass | fail | pass |

The registry errors are fail-closed image-data lookups, not policy
acceptance. With registry access the expected results are `pass` for `good`
and a keyless-identity failure for `wrong-identity`. The `unsigned` and
`mutable-tag` failures do not depend on registry access. `privileged-init`
confirms that the pod-security policy inspects init containers.

## Production enforcement

The enforce overlay was applied and all four policies became `Ready` with
`validationActions: [Deny]` and `failurePolicy: Fail`, scoped to
`ai-devsecops-prod`. Applying the fixtures to production with
`kubectl apply --dry-run=server` produced:

| Fixture | Result | Enforced by |
|---|---|---|
| `unsigned` | denied: image must be digest-pinned | image-reference-enforce |
| `mutable-tag` | denied: image does not have a digest | image-provenance-enforce |
| `privileged` | denied: violates restricted Pod Security | Pod Security Admission |
| `privileged-init` | denied: violates restricted Pod Security | Pod Security Admission |
| `good` | admitted | image provenance, image reference, and restricted Pod Security |
| `wrong-identity` | denied: keyless identity mismatch | image-provenance-enforce |

The `wrong-identity` denial reported that the image is signed by the
`refs/heads/phase5/containerize` workflow certificate, not the required
`refs/heads/main` identity. The `good` image carries the main-workflow
signature, CycloneDX SBOM attestation, and BuildKit provenance attestation and
is admitted.

Kyverno's pod-security policy also evaluates the privileged fixtures, as the
audit reports show. In production, Pod Security Admission rejected those
fixtures before the Kyverno webhook was called; both layers are intentional.

## Fresh staging data path

To exercise the Argo CD ordering from an empty namespace, the staging overlay
was rendered with the local image tags and applied in sync-wave order:

1. wave `-3`: Namespace;
2. wave `-2`: service account, data Services, PostgreSQL, VersityGW, and
   network policies;
3. wave `-1`: migration Job;
4. wave `0`: ConfigMap, application Services, API, worker, and ingress;
5. PostSync: object-store bucket initializer.

Results:

- PostgreSQL and the object store became ready in wave `-2`.
- The migration Job completed `1/1` on its first attempt in 7 seconds and
  logged `Database schema is ready.`
- The API and worker rolled out in wave `0`.
- The bucket initializer completed and logged `created bucket aida-artifacts`.
- The API returned `200` for `/healthz` and `/readyz`.
- A boto3 call from the API pod listed the `aida-artifacts` bucket.
- The completed migration Job remained in the namespace, with
  `argocd.argoproj.io/sync-options: Force=true,Replace=true` and no TTL.
- Replacing the completed Job with `kubectl replace --force` reran the
  migration in 8 seconds and logged `Database schema is ready.` again, so the
  forced-replacement path is idempotent.

## GitOps objects

In the initial disposable-cluster run, the Argo CD v2.13.0 CRDs accepted the
`ai-devsecops` AppProject and the five Applications (`aida-dev`, `aida-staging`,
`aida-production`, `aida-policies-audit`, and `aida-policies-enforce`). Argo CD
controllers were not installed in that cluster because it had no GitHub access,
so the wave ordering above was replayed with `kubectl` in the same order and
proved the dependency chain. A later run with Argo CD controllers installed
performed a live repository sync; see
[Live disposable-cluster acceptance run](#live-disposable-cluster-acceptance-run-2026-12-17).

## Pinned main image

- The merged `main` image
  `ghcr.io/jesser0103/ai-devsecops@sha256:cbc91551b9ebca7e28db48cf4553cc5e9625ecd3f7cef5c9a13a941c6df4d0a3`
  at commit `080f41c04ec7cc427665854e77aa5ed7818ef7f4` is pinned in the three
  overlays and the positive fixtures.
- The image was published by CI run
  [`50072956930`](https://github.com/jesser0103/AI-DevSecOps/actions/runs/50072956930),
  which signed the digest and attested the CycloneDX SBOM, BuildKit
  provenance, and image security receipt, then verified all four records.
  Keyless Cosign verification with the `main` workflow identity passed for the
  image signature and all three attestations; the receipt records schema `1.0`,
  decision `APPROVE`, the digest-bound image reference, workflow builder
  `https://github.com/jesser0103/AI-DevSecOps/.github/workflows/ci.yml@refs/heads/main`,
  run ID `50072956930`, and CycloneDX evidence.
- In the initial disposable-cluster run, Argo CD controllers were not installed,
  so the wave ordering was replayed directly with `kubectl`. The 2026-12-17 run
  installed Argo CD v2.13.0 and completed a live sync of `aida-staging` from
  `main` at `28c6d7ec23387633c91c320e469cb7633b7b8db7` with the previous pin
  `sha256:6797418d4e8f9ddf544fba2d4a93c3d2538bcbe7cc9b21c21156e44c97145b31`.

## Audit follow-up hardening (static and CI evidence)

The follow-up changes extend the Phase 5 controls without rewriting the
five-layer scanner or the Phase 3 receipts:

- **Image security receipt**: `security_py.receipts.image` creates and verifies
  a receipt binding the commit, digest, platform, workflow identity, run ID,
  SBOM digest, provenance digest, and `APPROVE` decision. The publish job
  creates and verifies it before Cosign attests it. Main CI run
  [`50043722828`](https://github.com/jesser0103/AI-DevSecOps/actions/runs/50043722828)
  first published the receipt-bearing digest, and Kyverno's
  `image-provenance` policy verifies and enforces the receipt schema, decision,
  digest binding, workflow builder, and CycloneDX evidence alongside the SBOM
  and provenance attestations.
- **Kyverno scoping**: the four policies no longer use an `objectSelector`
  label match. They match the service namespaces with one CEL
  `matchConditions` entry. The `unlabeled` and `unlabeled-good` fixtures are
  included in the CLI expectations. The workload-baseline probe rule exempts Job
  and CronJob controllers and their owned pods, covered by the `backup-cronjob`,
  `bucket-job`, and `job-pod` fixtures, while `missing-probes` verifies a
  standalone long-running Pod without probes still fails for 28 total
  expectations.
- **PolicyReport forwarding**: the service stores normalized Kyverno reports in
  PostgreSQL through the `c3d9f0a1b2e4` migration, exposes tenant-scoped ingest,
  list, and detail endpoints with `policy_report:read`/`policy_report:write`,
  and adds PolicyReport summaries and up to 20 open violations to the dashboard.
  `scripts/forward_policy_reports.py` sanitizes, deduplicates, batches, and
  forwards reports (or validates them with `--dry-run`). Focused service,
  migration, forwarder, receipt, and SARIF-filter tests pass locally.
- **Production secrets**: the production overlay renders an
  `external-secrets.io/v1` `ExternalSecret` named `aida-service-secrets` backed
  by `ClusterSecretStore/aida-secrets`, with the three remote keys documented
  in [`phase5-kubernetes.md`](phase5-kubernetes.md). The validator rejects
  plaintext Secret manifests.
- **PostgreSQL backups**: development and staging render the nightly
  `aida-postgres-backup` CronJob and `aida-postgres-backups` PVC with
  `pg_dump -Fc`, `pg_restore --list` verification, and retention pruning;
  production is validated to exclude both.
- **Ingress and egress**: staging and production ingress manifests force SSL
  redirects, send HSTS for one year, and bound body size and proxy timeouts.
  The base egress policy excludes `169.254.0.0/16`; production private egress is
  restricted to PostgreSQL `5432` and S3 `443` on placeholder `10.0.0.0/8`
  ranges that must be replaced with real endpoint CIDRs before deployment.
- **Code-scanning hygiene**: `scripts/filter_sarif.py` uploads HIGH/CRITICAL
  copies of Trivy SARIF results to code scanning while the complete reports
  remain workflow artifacts. The filtered uploads landed on `main` in run
  [`50043722828`](https://github.com/jesser0103/AI-DevSecOps/actions/runs/50043722828),
  reducing open code-scanning alerts from 544 to 86 container-image alerts;
  all remaining alerts were in `trivy-service-image`. The runtime image now
  applies Debian security upgrades so fixable OS-package alerts close on the
  next signed `main` build; unfixed upstream alerts are dismissed with
  package/CVE and compensating-control comments per the triage rules in
  [`phase5-kubernetes.md`](phase5-kubernetes.md). After the refreshed signed
  `main` image from run
  [`50048620824`](https://github.com/jesser0103/AI-DevSecOps/actions/runs/50048620824)
  and the triage pass, GitHub code scanning reports 0 open alerts (506
  fixed/closed and 75 dismissed as unfixed upstream, as of 2026-12-17).

## Live disposable-cluster acceptance run (2026-12-17)

A fresh disposable kind cluster (`aida-acceptance`, Kubernetes v1.31.0, one
control-plane node) ran the operator-facing Phase 5 checks end to end on
2026-12-17. The cluster used the pinned signed `main` image
`ghcr.io/jesser0103/ai-devsecops@sha256:6797418d4e8f9ddf544fba2d4a93c3d2538bcbe7cc9b21c21156e44c97145b31`
imported into the kind node, and the chart versions listed under
[Environment](#environment). The checks below used disposable-cluster
substitutions only (a fake External Secrets provider, a self-signed ingress TLS
secret, and a cluster-local Kyverno CA patch); no repository manifest was
changed for the run.

### Production ExternalSecret sync

External Secrets Operator chart `2.15.0` (app `v2.15.0`) ran in
`external-secrets` with its `external-secrets`,
`external-secrets-cert-controller`, and `external-secrets-webhook` Deployments
`Running` on `ghcr.io/external-secrets/external-secrets:v2.15.0`. For this
disposable cluster, `ClusterSecretStore/aida-secrets` used the ESO `fake`
provider seeded with test values for the three documented production remote
keys, standing in for the operator's real secret backend. Applying the
production overlay produced:

- `ExternalSecret/aida-service-secrets` in `ai-devsecops-prod` with
  `Ready=True`, reason `SecretSynced`, message `secret synced`.
- `Secret/aida-service-secrets` materialized with
  `SECURITY_SERVICE_DATABASE_URL`, `SECURITY_SERVICE_JWT_SECRET`, and
  `SECURITY_SERVICE_METRICS_TOKEN`, owned by the `ExternalSecret`
  (`creationPolicy: Owner`, `deletionPolicy: Retain`).

### Kyverno audit policies and PolicyReports

Kyverno chart `3.10.0` (app `v1.20.0`) ran in `kyverno`. Applying
`deploy/kyverno/overlays/audit` made all four policies report `READY=true` with
`validationActions: [Audit]`:
`ValidatingPolicy/aida-image-reference-audit`,
`ValidatingPolicy/aida-pod-security-audit`,
`ValidatingPolicy/aida-workload-baseline-audit`, and
`ImageValidatingPolicy/aida-image-provenance-audit`. The disposable controllers
used the node CA bundle mounted through `ConfigMap/kyverno-node-ca` with a
writable `/tmp` (`SSL_CERT_FILE` and `HOME`) because the local
`sourcemation/*:1.20.0` mirror images did not include a CA bundle; the
background and cleanup controllers were scaled to zero to fit the single-node
test environment.

The reports controller produced 17 `PolicyReport` objects in
`ai-devsecops-staging` covering the staged workloads and Jobs: 14 reports had
`fail: 0` with `pass: 4`, while three reports (`CronJob/aida-postgres-backup`,
`Job/aida-postgres-backup-acceptance`, and `Job/aida-object-store-bucket`) had
one failure each (3 failed checks total) for the
`aida-workload-baseline-audit` liveness/readiness-probe rule. Because the
overlay is audit-only, all of those workloads were admitted.

### Staging deploy, ingress, and backup

`deploy/kubernetes/bootstrap-secrets.sh` created
`aida-object-store-secrets`, `aida-postgres-secrets`, and
`aida-service-secrets` (64-character JWT secret) in `ai-devsecops-staging`, and
a self-signed `aida-staging-tls` Secret covered `aida-staging.example.com`.
Applying the staging overlay completed:

- `Job/aida-migrate` and `Job/aida-object-store-bucket` succeeded, logging
  `Database schema is ready.` and `created bucket aida-artifacts`.
- `StatefulSet/aida-postgres` and `StatefulSet/aida-object-store` pods and the
  `aida-api` and `aida-worker` Deployments became `Running` and `Ready`;
  `/healthz` and `/readyz` returned `200`.

ingress-nginx controller `v1.15.1` ran as the `nginx` `IngressClass`.
Port-forward checks against `Ingress/aida-api` with
`Host: aida-staging.example.com` observed:

- HTTP returned `308 Permanent Redirect` to
  `https://aida-staging.example.com/healthz`.
- HTTPS with the self-signed certificate returned `200` with body
  `{"status":"ok"}` and header
  `Strict-Transport-Security: max-age=31536000; includeSubDomains`.
- The generated controller configuration contained
  `force_ssl_redirect`/`ssl_redirect` enabled, `client_max_body_size 32m`, and
  `proxy_read_timeout 60s` / `proxy_send_timeout 60s`.

The backup CronJob ran as an on-demand Job `aida-postgres-backup-acceptance`
from `cronjob/aida-postgres-backup` and completed.
`PersistentVolumeClaim/aida-postgres-backups` was `Bound` (5Gi). A helper Pod
mounting the PVC found `/backups/aida-20261217T131645Z.dump` (32,013 bytes), and
`pg_restore --list` succeeded with 90 TOC entries.

### PolicyReport forwarding and dashboard

The tenant bootstrap path created tenant `demo` with administrator
`demo-admin`. An HS256 token for `sub=demo-admin` signed with the staging
`SECURITY_SERVICE_JWT_SECRET` (staging has no issuer/audience configured)
authenticated to the service API. Forwarding the 17 staging PolicyReports with
`scripts/forward_policy_reports.py` reported `forwarded: 17`, `loaded: 17`, and
`created: 17` on the first run; repeating the same forward returned
`created: 0`, `unchanged: 17`, and `forwarded: 17`, confirming idempotency.

- `GET /api/v1/tenants/demo/policy-reports` returned `200` with `total: 17`.
- `GET /api/v1/tenants/demo/policy-reports/{id}` returned `200` with sanitized
  results (for example `aida-image-provenance-audit` and
  `aida-image-reference-audit` `pass` entries).
- `GET /api/v1/tenants/demo/dashboard` returned `200` with
  `policy_reports.total_reports: 17`, `compliant_reports: 14`,
  `failing_reports: 3`, `failed_checks: 3`, three violation entries, and
  namespace statistics for `ai-devsecops-staging`.
- `GET /api/v1/tenants/other/policy-reports` returned `404`.

### Argo CD live sync

Argo CD chart `7.7.0` (app `v2.13.0`) ran in `argocd` with the
`argocd-application-controller-0`, `argocd-repo-server`, `argocd-server`,
`argocd-redis`, and `argocd-applicationset-controller` Pods `Running` and
`Ready` (and the `argocd-redis-secret-init` Job completed). Applying the
rendered `deploy/argocd` manifests created `AppProject/ai-devsecops` and its
five Applications.

`Application/aida-staging` completed a live automated sync from
`https://github.com/jesser0103/AI-DevSecOps.git` at `targetRevision: main`
(path `deploy/kubernetes/overlays/staging`) to namespace
`ai-devsecops-staging`:

- Status `Synced` and `Healthy`; operation phase `Succeeded`, started
  `2026-12-17T13:21:52Z` and finished `2026-12-17T13:26:46Z` with message
  `successfully synced (no more tasks)`.
- Compared revision `28c6d7ec23387633c91c320e469cb7633b7b8db7`.
- Sync result contained 21 Sync-phase resources plus the PostSync
  `Job/aida-object-store-bucket` hook, all with `hookPhase: Succeeded`; the
  wave ordering was Namespace (wave `-3`), data stores/Services/PVC/CronJob/
  NetworkPolicies (wave `-2`), `Job/aida-migrate` (wave `-1`), and the runtime
  ConfigMap/Services/Deployments/Ingress, followed by the PostSync bucket Job.
- Deployments, StatefulSets, the PVC, and the Ingress reported `Healthy`, and
  the completed migration Job remained in the namespace with
  `Force=true,Replace=true` and no TTL.

`Application/aida-policies-audit` also reached `Synced` and `Healthy` with a
succeeded operation at the same revision. The disposable single-node cluster
was CPU-constrained, so the run did not complete sync for the remaining
Applications (`aida-dev`, `aida-production`, and `aida-policies-enforce`);
they were accepted by the Argo CD CRDs but are not part of the staging
acceptance result.

Live validation of the new ExternalSecret sync, backup Job execution, ingress
annotations, PolicyReport forwarding, and Argo CD staging sync was completed on
2026-12-17 and is recorded above. Static rendering, schema validation, policy
tests, migration/dashboard tests, and forwarder tests continue to cover the
repository side.

## Dev live acceptance follow-up (2026-12-18)

A second fresh disposable kind cluster (`aida-acceptance`, Kubernetes v1.31.0,
one control-plane node) ran the follow-up live checks on 2026-12-18 against the
refreshed signed `main` image
`ghcr.io/jesser0103/ai-devsecops@sha256:cbc91551b9ebca7e28db48cf4553cc5e9625ecd3f7cef5c9a13a941c6df4d0a3`
at commit `932a7aaed3b2b0efb7a5fe61930633cbae84ce37`. Only Kyverno and Argo CD
were installed; External Secrets Operator, ingress-nginx, staging workloads,
and production rollout were not part of this run.

### Kyverno audit policies and PolicyReports

Kyverno chart `3.10.0` (app `v1.20.0`) ran in `kyverno` with the
disposable-cluster substitutions used on 2026-12-17: `sourcemation/*:1.20.0`
mirror images, `ConfigMap/kyverno-node-ca` mounted as
`/etc/ssl/certs/ca-certificates.crt`, a writable `/tmp` for `SSL_CERT_FILE` and
`HOME`, and the background/cleanup controllers, webhooks-cleanup, and legacy
policy-check hooks disabled. The `kyverno-admission-controller` and
`kyverno-reports-controller` Pods were `Running` and Ready with zero restarts.

Applying `deploy/kyverno/overlays/audit` made all four audit policies
`Ready=true` (`WebhookConfigured=True`, `RBACPermissionsGranted=True`) with
`validationActions: [Audit]` and the dev/staging namespace match condition:
`ValidatingPolicy/aida-image-reference-audit`,
`ValidatingPolicy/aida-pod-security-audit`,
`ValidatingPolicy/aida-workload-baseline-audit`, and
`ImageValidatingPolicy/aida-image-provenance-audit`.

The reports controller produced 17 `PolicyReport` objects in
`ai-devsecops-dev`, covering 2 Deployments, 2 ReplicaSets, 2 StatefulSets,
1 CronJob, 3 Jobs, and 7 Pods. Every report had the same summary: `pass: 4`,
`fail: 0`, `warn: 0`, `error: 0`, and `skip: 0` (68 passing checks total). All
four audit policies passed on every report, including the batch workloads and
Job-owned Pods covered by the probe-exemption fix:

- `CronJob/aida-postgres-backup`, `Job/aida-migrate`,
  `Job/aida-object-store-bucket`, and `Job/aida-postgres-backup-acceptance`
  each report `aida-workload-baseline-audit: pass`.
- Job-owned Pods `Pod/aida-migrate-xjcwl`,
  `Pod/aida-object-store-bucket-v86tf`, and
  `Pod/aida-postgres-backup-acceptance-t2fkq` each report `pass` for all four
  policies, including `aida-workload-baseline-audit`.

### Argo CD live sync

Argo CD chart `7.7.0` (app `v2.13.0`) ran in `argocd` with dex and
notifications disabled, server and applicationSet replicas set to `0`,
controller and repo-server replicas set to `1`, and the Redis image set to
`redis:7.2.4-alpine`. The application controller, repo server, and Redis Pods
were `Running` and Ready with zero restarts, and the
`argocd-redis-secret-init` Job completed. Applying
`deploy/argocd/project.yaml`, `deploy/argocd/applications/dev.yaml`, and
`deploy/argocd/applications/policies-enforce.yaml` created
`AppProject/ai-devsecops` and the two tested Applications only.

The `ai-devsecops-dev` namespace was created from the dev namespace manifest,
and `deploy/kubernetes/bootstrap-secrets.sh` with `AIDA_ENVIRONMENT=dev`
created `aida-object-store-secrets`, `aida-postgres-secrets`, and
`aida-service-secrets` in that namespace. `Application/aida-dev` completed an
automated sync from `https://github.com/jesser0103/AI-DevSecOps.git` at
`targetRevision: main` (path `deploy/kubernetes/overlays/dev`):

- Status `Synced` and `Healthy`; operation phase `Succeeded`, compared
  revision `932a7aaed3b2b0efb7a5fe61930633cbae84ce37`, started
  `2026-12-18T16:57:44Z`, finished `2026-12-18T17:06:56Z`, with message
  `successfully synced (no more tasks)`.
- The sync result contained 20 Sync resources (Namespace, six NetworkPolicies,
  ServiceAccount, PVC, Services, StatefulSets, CronJob, migration Job,
  ConfigMap, and Deployments) plus the PostSync `Job/aida-object-store-bucket`
  hook. The API, worker, PostgreSQL, and object-store Pods were `Running` and
  Ready with zero restarts.
- The `aida-postgres-backups` PVC uses `WaitForFirstConsumer` on the local-path
  provisioner, so the automated sync initially waited for the PVC to become
  healthy. A one-off `Job/aida-postgres-backup-acceptance` created from
  `cronjob/aida-postgres-backup` bound the PVC and completed `1/1` in 9 seconds
  (`17:05:52Z`–`17:06:01Z`). `Job/aida-migrate` then completed `1/1` in 10
  seconds (`17:06:23Z`–`17:06:33Z`) and logged `Database schema is ready.`;
  the PostSync bucket Job completed `1/1` in 10 seconds
  (`17:06:45Z`–`17:06:55Z`) and logged `created bucket aida-artifacts`.
- The API, worker, migration Job, and bucket Job ran the app image digest
  `sha256:cbc91551b9ebca7e28db48cf4553cc5e9625ecd3f7cef5c9a13a941c6df4d0a3`.
  PostgreSQL and the backup Job used
  `postgres:16-alpine@sha256:38fc304aa5b136f221507ef048367b45c83eb46f171b72bb944de128966a79d6`,
  and the object store used
  `versity/versitygw:v1.12.0@sha256:6c597c8e9f7aa4ea25ebc1c414349949d1b385a08eac84705e1ec2a876bb8158`.

`Application/aida-policies-enforce` was manually triggered at the same
revision with an `.operation` patch whose `initiatedBy.username` was
`acceptance-operator`. It reached `Synced` and `Healthy` with operation phase
`Succeeded` (`startedAt: 2026-12-18T16:57:41Z`,
`finishedAt: 2026-12-18T16:57:45Z`, message
`successfully synced (all tasks run)`), creating
`ImageValidatingPolicy/aida-image-provenance-enforce` and the three
`ValidatingPolicy` enforce policies. All four enforce policies reported
`Ready=true` (`WebhookConfigured=True`, `RBACPermissionsGranted=True`) with
`validationActions: [Deny]`, `failurePolicy: Fail`, and the
`ai-devsecops-prod` namespace match condition. This validates the manual
application sync and enforce policy readiness only; it did not deploy
production workloads or repeat the production ExternalSecret operator
prerequisites, and `aida-production` remains manual.
