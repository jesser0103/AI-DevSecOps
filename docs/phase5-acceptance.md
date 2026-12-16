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
| Argo CD CRDs | v2.13.0 |

The signed `main` image used for the acceptance run is
`ghcr.io/jesser0103/ai-devsecops@sha256:ec7af68ba15f35e00f45437b3137e480596fcb28fbb3695d7d013f5aa9f877d1`.
The merged `main` image
`ghcr.io/jesser0103/ai-devsecops@sha256:f3c09ab700285305aee95097787d3d5e84c302b6206618033539da591f693c44`
was published by `main` CI run
[`49782540125`](https://github.com/jesser0103/AI-DevSecOps/actions/runs/49782540125)
and is now pinned in the overlays and fixtures. It passed the same Kyverno
policy tests and production admission checks. Registry access was restored
before the production admission checks, so `good` and `wrong-identity` were
evaluated against GHCR. The staging runtime replay used
locally tagged copies of the service, PostgreSQL, and VersityGW images; the
committed overlays remain digest-pinned. The local acceptance cluster ran the
Kyverno v1.20.0 Docker Hub mirror images (`sourcemation/*:1.20.0`); those
mirror images lacked a CA bundle and pointed `HOME` at read-only `/nonexistent`,
so the disposable controllers were given the node CA bundle and a writable
sigstore cache path. No repository manifest was changed.

## Static validation

- `python scripts/validate_manifests.py` passes for `dev`, `staging`,
  `production`, `kyverno/audit`, `kyverno/enforce`, and `argocd`.
- `kustomize build` plus `kubeconform -strict` against Kubernetes 1.31:
  19/19 valid resources in `dev`, 20/20 in `staging`, and 15/15 in
  `production`.
- `kyverno test deploy/kyverno/tests --require-tests`: 16/16 with registry
  access. With GHCR unreachable the first run was 13/16 because the three
  `aida-image-provenance` checks returned a registry lookup error; those three
  now pass. `wrong-identity` fails verification because its keyless
  certificate SAN is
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

## Audit acceptance

The audit overlay was applied to the cluster. All four policies became
`Ready`. The six fixtures were admitted to `ai-devsecops-staging`, whose
Pod Security labels are `audit` and `warn`, so Kyverno could evaluate them
without Pod Security blocking admission first.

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

The Argo CD v2.13.0 CRDs accepted the `ai-devsecops` AppProject and the five
Applications (`aida-dev`, `aida-staging`, `aida-production`,
`aida-policies-audit`, and `aida-policies-enforce`). Argo CD controllers were
not installed in the disposable cluster because it had no GitHub access, so a
live repository sync was not performed. The wave ordering above was replayed
with `kubectl` in the same order and proved the dependency chain.

## Pinned main image

- The merged `main` image
  `ghcr.io/jesser0103/ai-devsecops@sha256:f3c09ab700285305aee95097787d3d5e84c302b6206618033539da591f693c44`
  is pinned in the three overlays and the positive fixtures.
- A live Argo CD sync was not performed in the disposable cluster because the
  cluster did not run Argo CD controllers. The wave ordering was replayed
  directly with `kubectl` in the same order.
