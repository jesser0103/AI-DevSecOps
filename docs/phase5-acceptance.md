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

The signed `main` image under test is
`ghcr.io/jesser0103/ai-devsecops@sha256:ec7af68ba15f35e00f45437b3137e480596fcb28fbb3695d7d013f5aa9f877d1`.
That is the digest that the overlays and fixtures pin. The runner had no GHCR
access, so it used locally tagged copies of the service image and the same
PostgreSQL and VersityGW images for the runtime checks. The committed
overlays remain digest-pinned; only the rendered copy applied to the
disposable cluster used local tags.

## Static validation

- `python scripts/validate_manifests.py` passes for `dev`, `staging`,
  `production`, `kyverno/audit`, `kyverno/enforce`, and `argocd`.
- `kustomize build` plus `kubeconform -strict` against Kubernetes 1.31:
  19/19 valid resources in `dev`, 20/20 in `staging`, and 15/15 in
  `production`.
- `kyverno test deploy/kyverno/tests --require-tests`: 13/16. The three
  `aida-image-provenance` checks failed with
  `failed to get imagedata: Get "https://ghcr.io/v2/"` because the runner had
  no registry access. The other 13 checks, including the init-container
  fixtures, passed. CI has registry access and runs the full 16 checks.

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
`ai-devsecops-prod`. Applying the fixtures to production produced:

| Fixture | Result | Enforced by |
|---|---|---|
| `unsigned` | denied: image has no digest | image-provenance |
| `mutable-tag` | denied: image has no digest | image-provenance |
| `privileged` | denied | restricted Pod Security Admission |
| `privileged-init` | denied | restricted Pod Security Admission |
| `good` | denied fail-closed while GHCR was unreachable | image-provenance |
| `wrong-identity` | denied fail-closed while GHCR was unreachable | image-provenance |

Kyverno's pod-security policy also evaluates the privileged fixtures, as the
audit reports show. In production, Pod Security Admission rejected those
fixtures before the Kyverno webhook was called; both layers are intentional.

The `good` and `wrong-identity` rows must be repeated with registry access;
they do not demonstrate signature acceptance or identity rejection yet.
Production is fail-closed in the meantime.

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

## Remaining checks

- Run the `manifests` CI job, including
  `kyverno test deploy/kyverno/tests --require-tests` with GHCR access.
- Publish the merged `main` image and update the pinned digest in all three
  overlays in a follow-up pull request.
- Repeat the `good` and `wrong-identity` production admission checks with
  GHCR reachable to demonstrate signed-image admission and identity rejection.
