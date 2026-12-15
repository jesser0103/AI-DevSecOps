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
| In-cluster data | `deploy/kubernetes/components/postgres`, `object-store` | Development and staging PostgreSQL and S3-compatible artifact storage |
| Argo CD | `deploy/argocd` | AppProject and Applications with automated non-production sync |
| Kyverno | `deploy/kyverno` | CEL policies for image provenance, digest pinning, pod security, and workload baseline; audit and enforce overlays |
| Policy tests | `deploy/kyverno/tests` | Compliant, unsigned, wrong-identity, mutable-tag, privileged, privileged-init, and migration fixtures |
| CI validation | `.github/workflows/ci.yml` `manifests` job | Kustomize build, structural policy checks, kubeconform, and Kyverno tests |

Development and staging use an in-cluster PostgreSQL StatefulSet and a
single-replica S3-compatible object store. The object store is
[VersityGW](https://github.com/versity/versitygw) with a POSIX backend; it gives
the API and worker shared artifact storage without a ReadWriteMany volume.
Production has no in-cluster database or object store: it expects a managed
PostgreSQL endpoint and an S3-compatible bucket, with credentials supplied by
the secret bootstrap or an instance/workload identity.

MinIO was the original staging choice, but its public images now require
registry authentication. VersityGW is a maintained, S3-compatible drop-in for
the same interface; replace the image digest deliberately if your registry
mirror provides a supported MinIO build.

## Pinned image

All overlays pin the same signed `main` image by digest:

```text
ghcr.io/jesser0103/ai-devsecops@sha256:ec7af68ba15f35e00f45437b3137e480596fcb28fbb3695d7d013f5aa9f877d1
```

That digest was published by the signed `main` workflow and verified with
keyless Cosign for the main-branch identity. Do not replace it with a floating
tag. After a new `main` image is published, update the `images[].digest` value
in all three overlays in one pull request, then let Argo CD reconcile the
change.

The Kyverno image policy requires:

- the Cosign keyless subject
  `https://github.com/jesser0103/AI-DevSecOps/.github/workflows/ci.yml@refs/heads/main`;
- the issuer `https://token.actions.githubusercontent.com`;
- a signed CycloneDX SBOM attestation;
- a signed SLSA provenance attestation whose builder is a run in this
  repository;
- a `sha256` digest on the image reference.

## Prerequisites

A cluster running Kubernetes 1.31 or newer needs:

1. Argo CD installed in the `argocd` namespace.
2. Kyverno 1.20 or newer installed with the `policies.kyverno.io/v1` CEL policy
   CRDs. Kyverno 1.20 no longer executes legacy `kyverno.io/v1`
   `ClusterPolicy` resources, so this repository uses `ValidatingPolicy` and
   `ImageValidatingPolicy`.
3. An ingress controller. The manifests assume the `ingress-nginx` namespace
   and a TLS secret per environment.
4. A default StorageClass for the development/staging PostgreSQL and object
   store PVCs.
5. A Prometheus-compatible scraper in the `monitoring` namespace if you want the
   policy-allowed metrics scrape path. API metrics require the generated
   `SECURITY_SERVICE_METRICS_TOKEN`.

The ingress hosts are placeholders:

| Overlay | Host | TLS secret |
|---|---|---|
| staging | `aida-staging.example.com` | `aida-staging-tls` |
| production | `aida.example.com` | `aida-production-tls` |

Change them before deploying to a real cluster. The API NetworkPolicy only
admits ingress from the `ingress-nginx` and `monitoring` namespaces; patch the
namespace labels if your controller or scraper uses different names.

## Secrets

Do not commit Kubernetes Secrets. The bootstrap script creates them from
environment variables or generated values:

```bash
# Development or staging: create a PostgreSQL password and the service secret.
AIDA_NAMESPACE=ai-devsecops-staging \
AIDA_ENVIRONMENT=staging \
./deploy/kubernetes/bootstrap-secrets.sh
```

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
secrets, and then let Argo CD adopt the namespace on its first sync.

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
object store, and network policies (wave -2), then the migration Job
(wave -1), and finally the runtime ConfigMap, application Services, API,
worker, ingress, and disruption budget (wave 0). Argo waits for each wave to
become healthy, so a fresh staging install does not race the database. The
migration Job is a normal sync resource with `Force=true,Replace=true`, which
lets Argo recreate the completed immutable Job when the pinned image changes;
it has no TTL, so the completed Job remains as the deployment record. It reads
only the out-of-band `aida-service-secrets` Secret because the runtime
ConfigMap is applied in wave 0. The object-store bucket initializer is a
`PostSync` hook; it waits for the object store and recreates the bucket if
needed.

## Staging acceptance

Complete these checks before promoting the enforce overlay or the production
workload:

1. `kubectl get job -n ai-devsecops-staging` shows `aida-migrate` and
   `aida-object-store-bucket` completed.
2. `kubectl get deployment -n ai-devsecops-staging` shows `aida-api` and
   `aida-worker` available, and `kubectl get pods -n ai-devsecops-staging`
   shows every pod `Running` and `Ready`.
3. The `aida-good` fixture is admitted and all four policies report `pass` for
   it.
4. The unsigned, wrong-identity, mutable-tag, privileged, and privileged-init
   fixtures are admitted in staging, and their PolicyReports contain failures
   for the expected policies.
5. After applying the enforce overlay, the same fixtures are rejected in
   `ai-devsecops-prod`, while the signed `aida-good` fixture is admitted.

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
```

In staging, the violating pods are admitted because the policies are in Audit
mode, and their PolicyReports contain failures. The `good.yaml` pod uses the
signed digest and passes all four policies. The `wrong-identity.yaml` fixture is
signed by the old feature-branch workflow, so it fails the keyless identity
check. The `unsigned.yaml` fixture uses an unsigned tag. The `privileged.yaml`
fixture omits the restricted security settings and requests `SYS_ADMIN`.
`privileged-init.yaml` hides the same violations in an init container.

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
| `good.yaml` | admits successfully |

The production namespace also sets
`pod-security.kubernetes.io/enforce: restricted`. Kyverno enforcement is
defense in depth alongside Pod Security Admission. Development and staging set
only the `audit` and `warn` Pod Security labels so a violating fixture can be
admitted and reported instead of being stopped before Kyverno evaluates it.

## CI validation

The `manifests` job runs on every pull request and on `main`:

1. `kustomize build` for all three Kubernetes overlays, both Kyverno overlays,
   and the Argo CD kustomization;
2. `scripts/validate_manifests.py`, which enforces digest pinning, pod
   hardening, network policies, Kyverno action/namespace scoping, keyless
   identity, attestation requirements, and manual production promotion;
3. `kubeconform -strict` against Kubernetes 1.31 schemas for the workload
   overlays;
4. `kyverno test deploy/kyverno/tests --require-tests` for the policy fixtures.
The `publish-image` job now depends on `manifests` in addition to the quality,
service, custom-scan, supply-chain, and container jobs. A manifest or policy
regression cannot publish a new signed image.

## Operational notes

- NetworkPolicy allows DNS, in-cluster PostgreSQL, the in-cluster object
  store, and outbound `443`/`22` to public addresses. Production additionally
  patches private `10.0.0.0/8` access for managed PostgreSQL and S3. Replace
  those CIDRs with the actual endpoints; do not widen them without review.
- The API and worker run as UID/GID `65532`, with a read-only root filesystem,
  `RuntimeDefault` seccomp, all capabilities dropped, and no service-account
  token mounted.
- `/tmp` is an `emptyDir`; the worker workspace and checkout volumes are
  `emptyDir` with size limits. The worker can clone repositories over the
  allowed egress paths.
- Back up the staging PostgreSQL and object-store PVCs, or replace both
  components with managed services, before treating staging as recoverable.
  The object-store bucket initializer only creates the bucket; it does not
  configure lifecycle, replication, or backups.
- Rotate the JWT secret, database password, and object-store credentials
  through the secret manager, then restart the Deployments. The bootstrap
  script is intentionally conservative and does not rotate existing secrets.
- The production S3 bucket must allow the service identity to read and write
  artifact keys. The database must be reachable from the cluster and must use
  TLS if it crosses an untrusted network.
