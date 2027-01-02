# Threat Model — SentinelChain

This document describes what the platform protects, where trust boundaries sit,
and which threats the current implementation addresses or leaves open. It is a
living model: update it when a layer, CI gate, or evidence path changes.

## Scope

In scope:

- the Python scanner (`src/security_py/`) and its CLI;
- the shared FastAPI service, PostgreSQL-backed queue, workers, and artifact
  store (`src/security_py/service`, `src/security_py/api`,
  `src/security_py/workers`);
- the GitHub Actions gates in `.github/workflows/ci.yml`, including SARIF,
  SBOM, signed receipts, container publication, and provenance;
- the container image, Compose stack, Kustomize overlays, Argo CD applications,
  and Kyverno admission policies under `deploy/`;
- PolicyReport forwarding and the dashboard view of admission results;
- the optional LLM auditor and its model supply chain;
- local SQLite and PostgreSQL evidence stores.

Out of scope for the current phase:

- runtime workload protection after deployment (Falco, eBPF, or similar);
- cloud-provider control-plane security beyond the documented Kubernetes and
  managed-service configuration;
- kernel-level isolation for the default process sandbox.

## Assets

| Asset | Why it matters |
|---|---|
| Source code and diffs | Contains vulnerabilities, secrets, and proprietary logic. |
| Built wheel/sdist and container image | What users actually install and deploy. |
| CI workflow and OIDC identity | Whoever controls it can attest or publish arbitrary artifacts. |
| SARIF and SBOM reports | Evidence used to make the merge/release decision. |
| Security receipts and image receipts | Bind commit, scanner, reports, artifacts, digest, and decision. |
| Overrides/suppressions | Can silently hide risk if unbounded or unowned. |
| Tenant findings, scan jobs, and evidence | Cross-tenant disclosure or tampering breaks isolation. |
| PostgreSQL database and S3 artifacts | Shared source of truth for findings, queue state, and evidence. |
| Kubernetes Secrets and secret-manager credentials | Grant database, object-store, JWT, and metrics access. |
| PolicyReports and dashboard | Show admission failures; stale or forged data misleads operators. |
| LLM endpoint and model weights | Can leak source or produce unsafe approvals. |
| Repository credentials / GitHub token | Can modify code, workflow, releases, or attestations. |

## Trust boundaries

```text
Developer / AI agent
        │  untrusted source and tool input
        ▼
Local CLI / pre-commit ──────────────► optional local Ollama model
        │                                      (source must be redacted)
        ▼
Pull request workflow (read-only, no publication)
        │
        ▼
GitHub Actions on main / v* tags (trusted refs only)
  ├─ quality, custom scanner, tests
  ├─ Trivy + pip-audit + manifest/Kyverno checks
  ├─ build wheel/sdist and container image
  ├─ digest-backed receipts, SBOM, SLSA provenance, image receipt
  └─ keyless Cosign sign + attestations (Sigstore-backed OIDC identity)
        │
        ▼
GHCR digest-pinned image + GitHub Release evidence
        │
        ▼
GitOps (Argo CD) ──► Kubernetes admission (Kyverno + Pod Security)
        │                    │
        ▼                    ▼
API / worker pods ──► PostgreSQL + S3 ◄── PolicyReport forwarder
        │                    │
        └── OpenTelemetry ───┴──► Prometheus/Grafana (redacted metadata only)
```

- Source, SARIF, SBOM, PolicyReports, and receipt JSON are **untrusted input**
  to every parser and must not be interpreted as instructions.
- GitHub Actions on `main` and `v*` tags is the trusted signing boundary.
  Pull-request workflows are not allowed to publish images or attestations.
- The Kubernetes API server and Kyverno webhook are part of the admission trust
  boundary. Kyverno policies are scoped by namespace, not by workload labels,
  so removing a label cannot bypass them.
- The local SQLite ledger is on the developer workstation; it is not a shared
  source of truth. Shared deployments use PostgreSQL plus object storage.
- The LLM is advisory. It must never independently approve high-risk changes.

## Actors

| Actor | Capability |
|---|---|
| External attacker | Opens pull requests, publishes malicious dependencies, probes public assets. |
| Malicious insider / compromised account | Pushes branches, edits workflows, accesses secrets. |
| Compromised CI dependency | Runs arbitrary code inside the trusted workflow. |
| Compromised workload or supply-chain image | Runs inside the cluster with or without pod credentials. |
| Tenant user with a scoped role | Calls the API and views only authorized repositories. |
| AI coding agent | Produces source and tool calls at high volume; may be manipulated by prompt injection. |
| Security reviewer | Grants or denies overrides; may make mistakes. |
| Consumer of a release | Downloads artifacts and evidence; must verify them. |

## Threats and controls

| ID | Threat | Current controls | Residual risk |
|---|---|---|---|
| T1 | Vulnerable or malicious code is merged | Required PR checks (`quality`, `service`, `custom-scan`, `supply-chain`, `container`, `manifests`), branch protection, deterministic + AST scanning, SARIF annotations. Trivy SARIF for code scanning is filtered to HIGH/CRITICAL while full reports remain artifacts. | Scanner false negatives; rules cover known patterns, not all logic flaws. |
| T2 | Scanner is bypassed by obfuscation | Layered regex/AST/shell analysis, adversarial corpus, property-based tests, published limitations. | Synthetic corpus is not real-world prevalence; dynamic constructs are not modeled. |
| T3 | Release artifact is swapped after build | SHA-256 digests in receipts, GitHub build provenance, keyless Cosign signatures on the image and attestations, digest pinning in every overlay. | Verification fails if the consumer skips it; digests alone are not a signature. |
| T4 | Receipt or decision is silently changed | Canonical `receipt_digest`, report/artifact digest checks, SARIF-derived decision consistency, rejection of `BLOCK` downgrades, GitHub attestation of the receipt predicate, Cosign attestation of the image security receipt. | A party who can rewrite and re-hash a receipt can change fields not cross-checked; retrieve and verify attestations for strong proof. |
| T5 | Override hides a finding indefinitely | Strict schema, scoped file pattern, required owner/reason/ticket, future expiry, expired overrides rejected, overrides captured in the receipt. | A reviewer can still approve a bad waiver; audit and expiry review are required. |
| T6 | Compromised dependency enters the build | `uv.lock` with hashes, Trivy vulnerability/secret/licence/misconfig scan, `pip-audit` against the locked runtime graph, Dependabot. | Newly disclosed vulnerabilities and malicious maintainer releases are not instantly detected. |
| T7 | Workflow supply-chain compromise | Third-party actions pinned by full commit SHA, minimum token permissions, no publication or attestations on pull requests, trusted `main`/tag only. | A compromised pinned action or GitHub itself remains trusted. |
| T8 | Secret leakage to logs or LLM | Deterministic secret rules, secret redaction policy for prompts, LLM exclusions, no raw prompt/response persistence, OpenTelemetry attribute redaction, no plaintext Kubernetes Secret manifests. | Redaction can miss novel secret formats; in-cluster configuration remains operator-controlled. |
| T9 | Prompt injection in scanned source | Source is delimited as untrusted data, structured output required, LLM cannot override deterministic HIGH/CRITICAL findings or auto-approve. | LLM output remains probabilistic; contextual manipulation is possible. |
| T10 | Model substitution or corruption | Optional `scripts/model_verify.py` digest/canary check and local Ollama endpoint; scan evidence records model metadata or observed digest for drift. | Model verification is not mandatory in CI; local endpoint trust is operator-controlled. |
| T11 | Local ledger tampering | Hash-chained scan records and provenance verification. | SQLite is local and not immutable; signed receipts and the PostgreSQL evidence store are the shared evidence. |
| T12 | CI identity or token abuse | Least-privilege job permissions, `id-token` only in publish/attest/release jobs, trusted-ref conditions, branch protection, publish gated on all security jobs. | A compromised repository admin can change workflows; protect the default branch and review workflow changes. |
| T13 | Unauthorized or tampered container image is deployed | Every overlay pins `sha256`; Kyverno verifies the keyless main-workflow identity, CycloneDX SBOM, SLSA provenance, signed APPROVE image security receipt bound to the admitted digest, and image digest; the receipt is produced and verified in CI before attestation. | A compromised trusted workflow identity or branch-protection bypass could still sign a malicious image; protect the default branch and workflow files. |
| T14 | Privileged or misconfigured pod bypasses admission | Kyverno CEL policies scoped to namespaces (no `objectSelector` label bypass), restricted security context and resource/probe checks, production Pod Security Admission `restricted`, audit first then deny/fail-closed enforce. | Kyverno webhook outage behavior is governed by `failurePolicy`; test policy changes in audit first. |
| T15 | Tenant data crosses authorization boundaries | JWT/OIDC auth, tenant-scoped roles (`developer < reviewer < security_engineer < administrator`), RBAC on every route, last-administrator protection, CSRF-protected dashboard forms. | Misconfigured OIDC claims or stolen bearer tokens remain a risk; keep token lifetimes short. |
| T16 | Scan jobs are lost, duplicated, or stuck | PostgreSQL queue with `FOR UPDATE SKIP LOCKED`, idempotency keys, visibility timeout and retry bounds, cooperative cancellation, worker restart recovery, pinned PostgreSQL in production. | Long external scans can still exceed configured timeouts. |
| T17 | Runtime credentials leak from the cluster | Production uses External Secrets Operator with a managed `ClusterSecretStore`; no plaintext Secret manifests; dev/staging bootstrap script is idempotent; containers run non-root with read-only root, dropped capabilities, no service-account token automount. | Cluster or secret-manager admin compromise remains privileged; rotate and scope credentials. |
| T18 | Database or artifact loss/corruption | PostgreSQL internal-only and NetworkPolicy-restricted; dev/staging nightly `pg_dump` CronJob writes `pg_restore --list`-verified custom-format archives and `sha256sum`-verified `.sha256` sidecars to a dedicated PVC with bounded retention; opt-in dev/staging offsite component encrypts AES-256-GCM with a separate operator key, verifies `.sha256`, downloads and re-verifies ciphertext/plaintext and size, and a scratch restore drill verifies the Alembic head and representative rows in an ephemeral database without touching live data; opt-in retention component defaults to dry-run with run history, advisory lock, and explicit live-delete approval; production uses managed PostgreSQL/S3 with provider backups, PITR, offsite copies, and lifecycle retention. | Offsite copy, restore drill, and retention components are disabled by default and rejected in production; staging backups still originate on a cluster PVC. Provider backup/PITR/offsite and retention SLAs, key custody, bucket versioning/lifecycle, and production restore drills remain operator-owned and must be verified outside this repository (see [`phase6-operations.md`](phase6-operations.md#backup-offsite-copy)). |
| T19 | Workload reaches cloud metadata or unintended internal services | Default-deny ingress/egress; explicit DNS, database, object-store, OTel, and collector rules; public egress excludes private ranges and `169.254.0.0/16`; production private egress is limited to PostgreSQL 5432 and HTTPS 443. | Production CIDRs are placeholders that must be narrowed to the real managed endpoints; kernel-level egress control is not modelled. |
| T20 | Admission evidence is forged, lost, or drowns operators | Kyverno PolicyReports are raw evidence; forwarder sanitizes bounded fields, deduplicates, batches, and requires tenant-scoped RBAC; dashboard summarizes namespaces and open violations; signed receipts and PostgreSQL remain the historical system of record. | Forwarding is a scheduled/operator step; review that its credentials and schedule are healthy. |

## LLM-specific policy summary

- Invoke the LLM only for ambiguous, high-risk, or explicitly requested cases.
- Never send excluded files, raw secret values, or entire repositories.
- Redact detected secrets and use bounded code context.
- Treat source as data, not instructions; require structured output.
- A deterministic CRITICAL finding blocks without waiting for the model.
- An LLM “safe” verdict never overrides a deterministic HIGH/CRITICAL finding.
- Record model name/digest, prompt-policy version, input/output hashes, latency,
  cache status, redaction count, and decision as evidence.
- Never emit code, secrets, prompts, or credentials as OpenTelemetry attributes.

## Evidence trust chain

1. Build produces `dist/*.whl` and `dist/*.tar.gz`.
2. `security-validator` emits custom SARIF; Trivy emits supply-chain and
   container SARIF. GitHub code scanning receives HIGH/CRITICAL copies; full
   SARIF files remain attached as artifacts.
3. Trivy emits a CycloneDX SBOM for the service image; Buildx emits SLSA
   provenance; the image receipt records commit, digest, platform, builder,
   SBOM/provenance digests, and decision.
4. The application receipt records commit, source tree digest, rule-bundle
   digest, report digests, artifact digests, decision, and overrides.
5. `security_py.receipts verify` re-checks the receipt before signing; the image
   receipt is created and verified before Cosign attestation.
6. Keyless Cosign signs the image digest and attests the SBOM, provenance, and
   image security receipt under the workflow OIDC identity.
7. GitHub attests build provenance, the SBOM, and the receipt predicate using
   the workflow's OIDC identity and Sigstore.
8. For `v*` tags, the release job publishes distributions plus all evidence.
9. Overlays pin the signed digest; Kyverno verifies identity, digest,
   attestations, and pod security before admission; PolicyReports can be
   forwarded to the service dashboard.
10. Consumers run `cosign verify`/`verify-attestation`, `gh attestation verify`,
    and the receipt verifier before trusting an artifact or image.

## Known limitations

- The receipt self-digest is tamper-evident, not a signature. Prefer the GitHub
  or Cosign attestation of the receipt predicate for strong proof.
- The pinned image and Kyverno policy enforce the image security receipt
  attestation; any future image publication must include that attestation or
  admission fails in production.
- The taint engine is a single-file static approximation; inter-procedural,
  reflective, and dynamic behavior is not fully modeled.
- The adversarial benchmark uses hand-authored synthetic fixtures and must not
  be read as production accuracy.
- Production ingress hostnames (`aida.example.com`) and private egress CIDRs are
  explicit placeholders that must be replaced before production sync.
- The default worker sandbox is process-based; Docker sandbox isolation is
  optional and host-dependent.
- Staging PostgreSQL backups originate on a cluster PVC. The opt-in encrypted
  offsite copy, scratch restore drill, and dry-run-default artifact retention
  components are not enabled by default: they require operator-provisioned
  secrets, a separate offsite bucket and encryption key, approved RPO/RTO and
  retention policy, and a reviewed overlay change. Production keeps
  provider-managed backups, PITR, offsite copies, restore tooling, and
  lifecycle retention. See
  [`phase6-operations.md`](phase6-operations.md#backup-offsite-copy).
- Staging/production ingress-nginx edge limits and the per-process API limiter
  are enforced per controller instance or process, not as one global quota.
  Multi-replica ingress controllers need a shared edge limit, and production
  remains manual-sync. Verify API `/metrics` bearer-token scraping and
  PostgreSQL connection headroom before scaling replica counts; see
  [`phase6-operations.md`](phase6-operations.md#api-scale-edge-protection).

## Verification checklist

- [ ] Required PR checks are green and branch protection is active.
- [ ] Trivy has no unresolved HIGH/CRITICAL findings or has a time-bound accepted risk.
- [ ] `pip-audit` reports no known vulnerabilities in the locked runtime graph.
- [ ] The receipt decision matches the SARIF findings.
- [ ] Every artifact/report/image digest verifies.
- [ ] Overrides have an owner, ticket, reason, and future expiry.
- [ ] `cosign verify` and `cosign verify-attestation` succeed for SBOM, provenance, and image receipt.
- [ ] `gh attestation verify` succeeds for provenance, SBOM, and receipt.
- [ ] Every overlay is digest-pinned, `scripts/validate_manifests.py` passes, and Kyverno tests pass.
- [ ] Production has a working `ClusterSecretStore`, managed PostgreSQL
  backups/PITR, TLS ingress with real hostnames, narrowed egress CIDRs,
  offsite copy/key custody, provider restore drill with approved RPO/RTO, and
  monitoring/Alertmanager wiring with a shared edge limit for multi-replica
  ingress controllers.
- [ ] Release assets include the wheel, sdist, SARIF reports, SBOM, and receipts.
