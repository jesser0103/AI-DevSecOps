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

The signed `main` image used for the original disposable-cluster acceptance
run is
`ghcr.io/jesser0103/ai-devsecops@sha256:ec7af68ba15f35e00f45437b3137e480596fcb28fbb3695d7d013f5aa9f877d1`.
The pinned `main` image
`ghcr.io/jesser0103/ai-devsecops@sha256:6797418d4e8f9ddf544fba2d4a93c3d2538bcbe7cc9b21c21156e44c97145b31`
was published by `main` CI run
[`50043722828`](https://github.com/jesser0103/AI-DevSecOps/actions/runs/50043722828)
and is pinned in the overlays and fixtures. It carries the signed image
security receipt attestation and is covered by the updated Kyverno tests and
manifest validator. Its predecessor main pin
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

The Argo CD v2.13.0 CRDs accepted the `ai-devsecops` AppProject and the five
Applications (`aida-dev`, `aida-staging`, `aida-production`,
`aida-policies-audit`, and `aida-policies-enforce`). Argo CD controllers were
not installed in the disposable cluster because it had no GitHub access, so a
live repository sync was not performed. The wave ordering above was replayed
with `kubectl` in the same order and proved the dependency chain.

## Pinned main image

- The merged `main` image
  `ghcr.io/jesser0103/ai-devsecops@sha256:6797418d4e8f9ddf544fba2d4a93c3d2538bcbe7cc9b21c21156e44c97145b31`
  is pinned in the three overlays and the positive fixtures.
- The image was published by CI run
  [`50043722828`](https://github.com/jesser0103/AI-DevSecOps/actions/runs/50043722828),
  which signed the digest and attested the CycloneDX SBOM, BuildKit
  provenance, and image security receipt, then verified all four records.
- A live Argo CD sync was not performed in the disposable cluster because the
  cluster did not run Argo CD controllers. The wave ordering was replayed
  directly with `kubectl` in the same order.

## Audit follow-up hardening (static and CI evidence)

The follow-up changes extend the Phase 5 controls without rewriting the
five-layer scanner or the Phase 3 receipts:

- **Image security receipt**: `security_py.receipts.image` creates and verifies
  a receipt binding the commit, digest, platform, workflow identity, run ID,
  SBOM digest, provenance digest, and `APPROVE` decision. The publish job
  creates and verifies it before Cosign attests it. Main CI run
  [`50043722828`](https://github.com/jesser0103/AI-DevSecOps/actions/runs/50043722828)
  published the receipt-bearing digest now pinned above, and Kyverno's
  `image-provenance` policy verifies and enforces the receipt schema, decision,
  digest binding, workflow builder, and CycloneDX evidence alongside the SBOM
  and provenance attestations.
- **Kyverno scoping**: the four policies no longer use an `objectSelector`
  label match. They match the service namespaces with one CEL
  `matchConditions` entry. The `unlabeled` and `unlabeled-good` fixtures are
  included in the 24 CLI expectations.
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

Live validation of the new ExternalSecret sync, backup Job execution, ingress
annotations, and PolicyReport forwarding against a disposable cluster remains
an operator acceptance step. Static rendering, schema validation, policy tests,
migration/dashboard tests, and forwarder tests cover the repository side.
