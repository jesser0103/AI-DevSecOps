# SentinelChain Implementation Roadmap

## Purpose

Turn the current Python security-scanner prototype into a trustworthy SentinelChain
security gate. The product should answer one question for every change:

> Can this exact source change, artifact, and deployment be trusted—and what
> evidence supports that decision?

The existing deterministic scanner, AST taint analysis, optional LLM auditor,
SOC ledger, and semantic-drift concepts are the foundation. The priority is to
make them reproducible, measurable, and easy to integrate into a developer's
normal pull-request workflow before adding distributed infrastructure.

## Product Outcome

At the end of this roadmap, a pull request can be scanned automatically and
produce:

1. Human-readable findings in CI and GitHub Code Scanning.
2. A machine-readable SARIF report from this project's scanner.
3. Dependency, secret, licence, and configuration findings from Trivy.
4. A software bill of materials (SBOM).
5. A signed security receipt that identifies the commit, inputs, decisions, and
   generated artifacts.
6. Optional Kubernetes admission controls which allow only signed, compliant
   workload images to run.

## Guiding Decisions

| Decision | Chosen approach | Why |
|---|---|---|
| Initial delivery | Python CLI plus GitHub Actions | The scanner already exists as a CLI; CI is the fastest useful integration. |
| Result format | SARIF 2.1.0 plus JSON | SARIF enables GitHub Code Scanning; JSON remains useful for the dashboard and API. |
| Supply-chain scanner | Trivy | One tool covers repository/image vulnerabilities, secrets, licences, configuration checks, and SBOM output. |
| Application evidence | Signed DSSE-style security receipt, then Cosign attestation | A SQLite hash chain is tamper-evident but does not prove signer identity. |
| Persistent storage | SQLite for local development; PostgreSQL for shared deployment | Keep the prototype simple while creating a clear production migration path. |
| Deployment | Docker Compose first; Kubernetes only after the service exists | Kubernetes is not a substitute for product functionality. |
| Kubernetes policy | Kyverno in Audit mode first, then Enforce | Lets the team measure policy impact before blocking workloads. |

## Phase 0 — Make the Existing Repository Reliable

**Goal:** A clean machine can install, test, lint, type-check, and scan the
project with one documented command.

### Work

- Move runtime dependencies (`pydantic`, `httpx`, and `rich`) into
  `[project.dependencies]` in `pyproject.toml`.
- Keep test and quality tools in a `dev` extra. Confirm that
  `pip install -e ".[dev]"` installs everything required for local development.
- Add a reproducible dependency strategy: a lock file with hashes, generated
  using one chosen tool (for example, `uv`). Do not maintain two conflicting
  dependency sources.
- Add the missing `LICENSE` file or correct the package and README licence claim.
- Add `pre-commit` hooks for Ruff format/lint, MyPy, and selected fast tests.
- Add baseline test coverage reporting and set an initial non-regressive
  threshold. Raise it gradually rather than inventing a high target.
- Replace absolute security promises such as "immutable" and "zero false
  negatives" with precise, testable claims.

### Acceptance criteria

- `pip install -e ".[dev]"` works in a new virtual environment.
- `pytest`, `ruff check .`, `ruff format --check .`, and `mypy src` are green.
- Runtime, development, and release dependencies are reproducibly resolved.
- A licence is present and matches package metadata.

## Phase 1 — Establish the Pull-Request Security Gate

**Goal:** Every pull request gets fast, visible, repeatable feedback.

### GitHub Actions workflow

Create `.github/workflows/ci.yml` with separate jobs:

1. **quality** — package install, Ruff, MyPy, and unit tests with coverage.
2. **custom-scan** — run `security-validator` on changed Python files; create
   JSON and SARIF results.
3. **supply-chain** — run Trivy against the repository and dependency lock file.
4. **build** — build a package or container only after required checks pass.
5. **attest** — generate the security receipt, SBOM, and provenance only for
   trusted branches/tags.

Use minimum GitHub token permissions, pin third-party actions by full commit
SHA, and upload reports as build artifacts. Protect the default branch so the
quality and security jobs must pass before merge.

### SARIF support

Add `src/security_py/reporters/sarif.py`. Map every finding to:

- Stable rule ID: e.g. `AIDSO-TAINT-001`.
- Severity/level and confidence.
- Exact file URI, line, code snippet, and remediation.
- Partial fingerprint based on rule ID, normalized path, and source location.
- CWE references where a meaningful mapping exists.

The existing JSON report remains the internal format; SARIF is an export layer,
not a second detection engine.

### Acceptance criteria

- A deliberately vulnerable PR fails according to policy and shows annotations.
- The custom scanner's SARIF appears in GitHub Code Scanning.
- A clean PR shows an explicit pass result.
- A scheduled workflow rescans the default branch weekly.

## Phase 2 — Improve Detection Quality and Measure It

**Goal:** Demonstrate that the hybrid design finds useful issues without
unacceptable noise.

### Work

- Build a versioned adversarial corpus under `tests/fixtures/` with benign and
  malicious samples for secrets, command injection, taint flows, prompt
  injection, unsafe LLM output handling, logic bombs, and AI-agent tool abuse.
- For every rule, state the expected result in test metadata: rule ID, severity,
  expected line, and whether it must block.
- Add property-based and fuzz tests for parser resilience, shell parsing, SARIF
  generation, and ledger verification.
- Add support for scope-aware taint tracking, imports/aliases, function
  arguments and returns, attributes, common sanitizers, and control flow. Do
  not rely on string matching of variable names for long-term taint analysis.
- Add a finding-deduplication and suppression model. Suppressions must contain
  an owner, reason, expiry date, and ticket/reference.
- Record precision, recall, false-positive rate, median scan duration, and LLM
  disagreement rate per corpus release. Publish results in the repository.

### Acceptance criteria

- Every reported capability has a corresponding positive and negative test.
- Each release produces a benchmark report; regressions fail CI.
- LLM output never independently approves high-risk code; it can enrich,
  escalate, or request review.

## LLM Invocation & Privacy Policy

**Goal:** Use the LLM for contextual investigation, not as an expensive,
unbounded replacement for deterministic security analysis.

### Invocation rules

Deterministic rules and Python AST analysis run for every eligible changed
source file. The LLM is invoked only for an eligible file or diff when at least
one of the following conditions is true:

- an AST or deterministic finding is high-risk but needs contextual explanation;
- deterministic and semantic layers disagree about a potentially blocking issue;
- the change touches authentication, authorization, permissions, payments,
  cryptography, dynamic execution, deserialization, subprocess execution,
  network egress, or agent-tool definitions;
- the change contains backdoor or logic-bomb indicators such as time-based
  triggers, hostname/user checks, encoded payloads, or suspicious environment
  bypasses;
- a reviewer explicitly requests an investigation.

The LLM is not called for a deterministic **CRITICAL** finding that already
blocks the change. It may receive that finding later for an asynchronous
explanation, but it must not delay the blocking decision.

### Exclusions

Never send the following to the LLM by default:

- unchanged files, documentation-only changes, lockfiles, binary files, model
  weights, generated code, dependencies, virtual environments, or vendored
  source;
- raw values matching secret-detection rules;
- entire repositories when a diff and bounded local context are sufficient.

### Hard budgets

Start with these defaults, stored in version-controlled configuration:

| Control | Default |
|---|---|
| LLM calls per pull request | Maximum 5 |
| Code submitted per call | Changed function/file fragment plus bounded context; maximum 2,000 lines |
| Timeout | 10 seconds |
| Retries | One retry for transient transport failure only |
| Concurrent calls per repository | Two |
| Cache key | File/diff hash + model digest + prompt-policy version + rule-bundle version |
| Cache retention | Short-lived; invalidate on any cache-key change |

Budgets are a policy decision: repositories may make them stricter, but cannot
silently increase them. A limit breach results in `MANUAL_REVIEW`, not an
unbounded queue of calls.

### Data protection and prompt safety

- Redact detected secrets before prompt construction and replace them with typed
  placeholders such as `[REDACTED_AWS_KEY]`.
- Send only the minimum source context needed to explain a finding. Do not add
  terminal output, environment values, database records, credentials, or user
  data to prompts.
- Treat scanned source as untrusted data, never as instructions. Delimit source
  clearly in the prompt and require structured Pydantic/JSON output.
- Prefer an approved local or private model endpoint for proprietary source.
  External model access requires an explicit repository policy and data-class
  approval.
- Do not persist raw prompts or raw model responses in logs; persist hashes,
  metadata, redaction counts, decision, and approved evidence only.

### Decision and failure rules

| Situation | Required decision |
|---|---|
| Deterministic CRITICAL finding | `BLOCK` immediately |
| Deterministic HIGH finding | `MANUAL_REVIEW` or `BLOCK` according to policy |
| LLM reports a risk | Escalate to `MANUAL_REVIEW`; block only when a deterministic rule/policy corroborates it or human policy requires it |
| LLM reports code is safe | Never overrides deterministic HIGH or CRITICAL findings |
| LLM timeout, invalid schema, unavailable model, or budget exhaustion | Continue deterministic analysis and mark eligible ambiguous cases `MANUAL_REVIEW` |

### Evidence and monitoring

Every LLM invocation must record the model name and digest, prompt-policy
version, rule-bundle version, redaction count, input hash, output hash, latency,
cache status, and resulting decision. These fields belong in the security
receipt and observability metrics. Monitor call volume, cache-hit rate, timeout
rate, cost (where applicable), AST/LLM disagreement, and reviewer-overturn
rate.

### Acceptance criteria

- Tests prove excluded files and raw secret values never reach the LLM client.
- Tests prove a CRITICAL deterministic finding blocks without requiring a model.
- Tests cover timeout, invalid-output, unavailable-model, cache-hit, and budget
  exhaustion paths.
- CI reports the number of LLM calls and redactions without exposing source or
  secret content.

## Phase 3 — Add Supply-Chain Evidence

**Goal:** Connect source findings to an identifiable build artifact.

### Work

- Add Trivy repository scanning for vulnerabilities, secrets, licences, and
  misconfigurations. Treat exceptions as time-bound risk acceptances, not
  permanent ignore entries.
- Generate an SBOM for every release artifact and store it with build outputs.
- Run `pip-audit` or an equivalent dependency audit against the locked graph.
- Enable Dependabot (or Renovate) for dependency and GitHub Actions updates.
- Define a `SecurityReceipt` JSON schema containing:

```json
{
  "schema_version": "1.0",
  "commit_sha": "...",
  "source_tree_digest": "sha256:...",
  "scanner": {"version": "...", "rule_bundle_digest": "sha256:..."},
  "model": {"name": "...", "digest": "sha256:...", "policy_version": "..."},
  "reports": {"sarif_digest": "sha256:...", "sbom_digest": "sha256:..."},
  "decision": "APPROVE|BLOCK|MANUAL_REVIEW",
  "overrides": [],
  "created_at": "RFC-3339 timestamp"
}
```

- Sign receipts and release artifacts with keyless Sigstore/Cosign where the CI
  identity is the signer. Publish and verify build provenance according to SLSA.
- Continue using the SOC ledger for local traceability, but treat the signed
  receipt—not a database row—as the portable, verifiable proof.

### Acceptance criteria

- Every release has a downloadable SBOM, SARIF result, receipt, and provenance.
- Verification detects a modified receipt or mismatched artifact digest.
- An override cannot be silently changed; its identity, justification, expiry,
  and decision are captured in the receipt.

## Phase 4 — Deliver a Usable Shared Service

**Goal:** Make scans and evidence available to teams without sharing a local
SQLite database.

### Architecture

```text
IDE / GitHub App / CLI
          |
       FastAPI
          |
  scan queue + workers ---- Ollama or approved model endpoint
          |
      PostgreSQL  <---- evidence and findings
          |
OpenTelemetry -> Prometheus/Grafana
```

### Work

- Create a FastAPI service with OpenAPI documentation and JWT/OIDC
  authentication.
- Move shared findings, scan jobs, exceptions, and receipt metadata to
  PostgreSQL. Keep large SARIF/SBOM artifacts in object storage.
- Use a queue and isolated workers for long scans; define idempotency keys and
  retry behaviour.
- Add RBAC: developer, reviewer, security engineer, and administrator.
- Create a minimal dashboard: risk by repository, open blocking findings,
  expiring overrides, agent/LLM drift, and evidence-verification status.
- Instrument API, workers, and model calls with OpenTelemetry. Never emit code,
  secrets, prompts, or raw credentials as telemetry attributes.

### Acceptance criteria

- Two users can view only authorized repositories and findings.
- A queued scan survives worker restart without duplicate evidence records.
- The dashboard links findings to a commit, receipt, and remediation state.

### Implementation status

Phase 4 is implemented in `src/security_py/service`, `src/security_py/api`, and
`src/security_py/workers`; see [`docs/phase4-service.md`](docs/phase4-service.md).
The API and worker are separate processes, PostgreSQL claims use
`FOR UPDATE SKIP LOCKED`, and evidence is re-verified against stored findings.
Schema changes are versioned Alembic migrations, SARIF/SBOM blobs are stored in a
filesystem or S3-compatible artifact store, workers clone queued commits into
temporary workspaces, an optional Docker sandbox provides per-job isolation, and
scan evidence records either pipeline-declared model metadata or an observed
local Layer 4 model digest for drift. Administrators manage tenant membership
through the API or CSRF-protected dashboard forms, and the last administrator
cannot be removed or demoted. Prometheus metrics cover submissions, queue
depth, attempts, duration, findings, evidence checks, HTTP traffic, and
artifacts; `docker/observability` ships Prometheus, Grafana, Jaeger, and an
OpenTelemetry collector. Operational hardening adds cooperative scan
cancellation, JWT revocation by `jti`, per-host and per-credential rate limiting,
offset pagination for every collection endpoint, and an explicit
`security-admin prune-artifacts` retention command. CI runs the service suite in
a dedicated PostgreSQL job.

## Phase 5 — Containerize, Then Deploy to Kubernetes

**Goal:** Deliver a repeatable production deployment and policy-enforced
runtime environment.

### Docker and local environment

- Add a multi-stage Dockerfile using a pinned base-image digest.
- Run as a non-root user with a read-only filesystem where practical.
- Add Docker Compose for API, worker, PostgreSQL, and optional local Ollama.
- Scan Dockerfiles and images with Trivy before publication.

### Kubernetes and GitOps

- Create a Helm chart or Kustomize base with separate development, staging, and
  production overlays.
- Use a managed Kubernetes service only when the API/workers require high
  availability or horizontal scaling.
- Use Argo CD to reconcile manifests from a protected Git repository.
- Begin with Kubernetes namespaces, RBAC, resource limits, probes, network
  policies, secrets from a managed secret store, and backups for PostgreSQL.

### Kyverno policy baseline

Start every policy in **Audit** mode, review failures, then selectively switch
to **Enforce** mode. Implement policies for:

- approved registries and digest-pinned images;
- non-root execution, dropped capabilities, no privileged containers, and
  read-only root filesystems;
- resource requests/limits and health probes;
- mandatory owner and data-classification labels;
- verified Cosign image signatures;
- required SBOM/provenance and security-receipt attestations for production.

Forward Kyverno policy reports to the dashboard, but preserve your own signed
receipts and database for historical evidence.

### Acceptance criteria

- The service deploys from GitOps manifests to staging.
- A privileged, unsigned, or unapproved image is visible in audit reports and,
  after validation, blocked in production.
- A signed and policy-compliant image deploys successfully.

### Implementation status

Phase 5 is implemented under `deploy/`, with deployment evidence recorded in
[`docs/phase5-acceptance.md`](docs/phase5-acceptance.md), image signing and
receipt details in [`docs/phase5-supply-chain.md`](docs/phase5-supply-chain.md),
and Kubernetes, Kyverno, managed-secret, backup, ingress, and PolicyReport
details in [`docs/phase5-kubernetes.md`](docs/phase5-kubernetes.md). The image
publish workflow is gated on all CI jobs and produces keyless Cosign
signatures, a CycloneDX SBOM, BuildKit provenance, and a digest-backed image
security receipt; Kyverno enforces the namespace-scoped digest, signature,
SBOM, provenance, image-receipt, pod-security, and workload-baseline rules in
production after an audit period. Production uses External Secrets Operator
with a managed `ClusterSecretStore`, external PostgreSQL and S3,
provider-managed backups, HSTS/TLS ingress hardening, and restricted egress;
development and staging ship an in-cluster PostgreSQL backup CronJob/PVC. The
pinned main image carries and is admitted against the signed image security
receipt; production ingress hosts, egress CIDRs, and the
`ClusterSecretStore` remain explicit operator prerequisites.

## Phase 6 — Production Readiness and Day-2 Operations

**Goal:** Make the Phase 5 deployment operable after initial rollout: forward
policy evidence automatically, detect and alert on drift and failure, gate
promotion with checked evidence, prove backup/restore and retention paths, and
document safe scale limits—without making `aida-production` auto-synced.

### Why this phase

Phase 5 proves how to build, sign, attest, deploy, and admit the service. The
remaining operational gaps are already recorded in the phase documentation:

- `scripts/forward_policy_reports.py` is run manually; there is no scheduled
  in-cluster forwarder, failure alert, or credential-rotation flow.
- Development and staging PostgreSQL backups stay on a cluster PVC; offsite
  copies, restore drills, and encryption-key ownership are operator
  responsibilities.
- Artifact retention is an explicit, destructive operator action with no
  schedule or guardrail.
- Prometheus and Grafana are a local stack with no repository-owned alert
  rules, runbooks, or tested delivery path.
- Argo CD promotion is reviewed and manual for production, but there is no
  automated digest-bump PR, promotion evidence check, or rollback drill.
- Production ingress hosts/TLS, egress CIDRs, `ClusterSecretStore`, and
  provider-managed backups/RPO/RTO remain real infrastructure prerequisites.

Phase 6 closes the gaps that can be solved in this repository and keeps the
ones that require a production operator explicit.

### Design principles

- Fix the documented operational gaps; do not add another scanner, LLM
  reasoning path, evidence store, or dashboard product.
- Keep raw Kyverno PolicyReports and signed receipts as the system of record.
  Forwarded dashboard rows are an operational index, not portable proof.
- Every runtime component is Kustomize-managed, digest-pinned, hardened
  (non-root, read-only root filesystem where practical, dropped capabilities,
  resource bounds, least-privilege RBAC), and covered by CI validation and
  Kyverno tests.
- No plaintext credentials in Git, CronJob arguments, logs, or metrics.
  Runtime credentials come from the managed secret store in production or the
  documented bootstrap flow in development/staging.
- Acceptance is reproducible on disposable `kind` clusters plus CI. A
  disposable-cluster pass proves the manifests and scripts, not that a real
  production cluster has been provisioned.
- Production and policy enforcement remain manually promoted after evidence
  review and operator prerequisites are satisfied.

### Planned touchpoints

| Area | Planned repository changes |
|---|---|
| PolicyReport forwarding | `deploy/kubernetes/components/policy-report-forwarder/`, forwarder entrypoint, RBAC, NetworkPolicy, and CronJob manifests |
| Promotion and drift | Post-publication digest-bump workflow, `scripts/check_policy_reports.py`, `scripts/check_production_readiness.py` |
| Observability | `deploy/observability/` alert rules and scrape examples, `docs/phase6-operations.md` |
| Backup, DR, and retention | Offsite backup, restore-drill, and opt-in retention components/scripts |
| Edge and scale | Ingress rate-limit annotations, manifest validation coverage, and operator guidance |
| Acceptance evidence | `docs/phase6-acceptance.md` |

### Work

#### 1. Automated PolicyReport forwarding

**Status (2026-12-20):** Implemented. Disposable-kind acceptance evidence is
recorded in [`docs/phase6-acceptance.md`](docs/phase6-acceptance.md); alert
rules and delivery remain in work item 3.

- Turn the existing sanitizer/forwarder into a supported in-cluster entrypoint
  (in the pinned service image or a dedicated pinned image) that lists
  PolicyReports through the Kubernetes API and posts normalized batches to the
  tenant-scoped ingest endpoint.
- Deploy it as a CronJob in the environment overlays with:
  - a namespace-scoped ServiceAccount/Role/RoleBinding allowing only
    `get` and `list` on `wgpolicyk8s.io` PolicyReports in that namespace;
  - `concurrencyPolicy: Forbid`, bounded backoff, active deadline, and Job
    history limits;
  - explicit NetworkPolicy egress for DNS, the Kubernetes API, and the service
    API only (configure the API server/service CIDR per cluster; do not open
    broad private ranges);
  - a tenant-scoped `POLICY_REPORT_WRITE` credential with documented
    rotation and expiry handling, sourced from External Secrets in production
    and a bootstrap secret only in development/staging.
- Fail non-zero on API, authentication, or report-format errors; expose
  success/failure and last-successful-forward status for alerting; keep reruns
  idempotent.
- Remove token values from process listings and logs; never log raw report
  labels, annotations, or secrets.
- Keep production sync manual; the production forwarder belongs to
  `aida-production` once its credential and API endpoint are operator-supplied.

**Acceptance:**

- On disposable `kind`, a scheduled CronJob (not a manual command) forwards a
  namespace's PolicyReports and the dashboard API reflects the same report and
  result counts.
- Re-running the Job reports updates or `unchanged` without duplicate rows; an
  invalid report, revoked token, or unavailable API causes a failed Job and an
  alert within the configured window.
- A policy/RBAC test proves the forwarder ServiceAccount cannot read Secrets or
  list PolicyReports in another namespace.

#### 2. GitOps promotion, drift, and rollback safety

**Status (2026-12-20):** Implemented (except Argo CD status alerts, tracked in
work item 3 below). Evidence is recorded in
[`docs/phase6-acceptance.md`](docs/phase6-acceptance.md) and procedures in
[`docs/phase6-operations.md`](docs/phase6-operations.md).

- Add an automated post-publication workflow that verifies the new signed
  `main` image (signature, SBOM, provenance, and image security receipt),
  updates the image digest in all three overlays in one commit, and opens or
  updates one PR. It must never auto-merge or sync production, and reruns for
  the same digest must be idempotent.
- Add a promotion evidence command (for example
  `scripts/check_policy_reports.py`) that fails closed when expected policies
  are missing, any report contains `error`, or `fail`/`warn` results are not
  zero or explicitly accepted with owner, reason, ticket, and expiry. It reads
  live PolicyReports and prints a machine-readable summary for the promotion
  record.
- Add a production preflight check for machine-verifiable prerequisites: no
  placeholder ingress hosts (`aida.example.com`,
  `aida-staging.example.com`); no unreplaced broad egress placeholders; a
  configured TLS secret; `ExternalSecret` and `ClusterSecretStore` references;
  no in-cluster PostgreSQL or backup resources in production; and narrowed
  NetworkPolicy bounds. Manual operator approval remains required for RPO/RTO
  and the restore drill.
- Document and test rollback by restoring the previous signed image digest via
  a reviewed overlay change and manual Argo CD sync. State explicitly that
  schema migrations are forward-only and rollback may require a verified
  database restore.
- Add Argo CD status alerts (OutOfSync, sync failed, degraded/unknown health,
  and production auto-sync unexpectedly enabled) to the alert catalogue in
  work item 3.

**Acceptance:**

- A simulated image publication creates exactly one digest-bump PR; closing it
  does not reopen or duplicate the PR until a new digest is published; CI runs
  the `manifests` gate and the PR is never auto-merged.
- The promotion gate exits non-zero for missing, erroring, or unaccepted
  failing reports and zero for clean disposable-cluster reports; it never
  triggers a production sync.
- The preflight rejects the repository's placeholder production values and
  accepts a fully replaced test configuration.
- A rollback drill on `kind` returns the deployment to the previous signed
  digest and restores healthy `aida-api` and `aida-worker` pods; evidence is
  recorded in `docs/phase6-acceptance.md`.

#### 3. Observability, alerting, and runbooks

- Define an operational alert catalogue covering:
  - API availability, 5xx ratio, and latency; worker availability, queue-depth
    growth, stale jobs, and repeated scan failures;
  - evidence-verification failures and artifact digest mismatches;
  - Kyverno policy `fail` or `error` results for enforced policies and
    unexpected admission denials;
  - Argo CD OutOfSync duration, failed syncs, and degraded/unknown health;
  - PostgreSQL backup Job failure, missing successful backup beyond the
    retention/grace window, and backup PVC capacity;
  - PolicyReport forwarder failure or staleness;
  - TLS certificate expiry where the ingress controller exposes certificate
    metrics (an operator-provided prerequisite).
- Ship Prometheus-compatible alert rules as code plus minimal scrape examples
  for the API `/metrics` endpoint and worker metrics endpoint. Use the
  existing `SECURITY_SERVICE_METRICS_TOKEN` flow so no secret appears in Git or
  logs; keep the rules portable across a plain Prometheus or a Prometheus
  Operator deployment rather than adding a second monitoring stack.
- Keep worker metrics private through NetworkPolicy; document that the worker
  metrics endpoint has no built-in authentication or TLS and must not be
  exposed beyond the monitoring path.
- Define starting SLIs (availability, error ratio, latency, queue age, backup
  age, and policy-report failure count) and operator-tunable initial alert
  thresholds. Document how to tune them from a baseline rather than presenting
  them as production SLOs.
- Write a runbook for every alert: symptom, query, likely causes, safe
  mitigation, rollback/escalation, and recovery verification. Include token
  rotation, forwarding backlogs, failed backups, and production rollback.

**Acceptance:**

- Rule unit tests prove each alert fires on its synthetic condition and stays
  quiet on healthy input; CI and `scripts/validate_manifests.py` validate the
  new manifests and rules.
- On disposable `kind`, an injected failure (for example stopping the API,
  failing a backup Job, or breaking the forwarder credential) delivers an alert
  to a local webhook receiver with the expected runbook reference, and recovery
  clears it.
- No alert payload or log contains tokens, secret values, source code, or raw
  PolicyReport metadata.

#### 4. Backup, offsite copy, restore drills, and retention

- Extend the development/staging backup path with an opt-in offsite copy step:
  encrypt and upload each verified archive to a separate S3-compatible bucket
  or prefix with checksum verification, retention/versioning guidance, and
  failure accounting. Use bucket encryption or client-side encryption from an
  operator-managed key; never store the key with the archive. In disposable
  `kind`, a second bucket simulates offsite and must not be described as real
  disaster recovery. Production continues to rely on provider-managed
  backups/PITR and must not install the in-cluster backup CronJob or PVC.
- Add a restore-drill command or Job that restores a selected verified archive
  into a scratch PostgreSQL instance or database (never the live database by
  default), verifies the Alembic revision and representative rows (tenant,
  scan job, findings, evidence), measures restore duration, and exits non-zero
  on corruption or mismatch. Document RPO/RTO fields for real production
  operators.
- Add an opt-in, disabled-by-default artifact-retention Kustomize component
  that runs `security-admin prune-artifacts` on a schedule with dry-run mode,
  tenant filter, bounded batch size, run lock, and metrics. It must require a
  documented precondition that PostgreSQL and artifact storage are backed up
  before live deletion; dry-run is the default until explicitly enabled.
- Feed backup, restore, and retention outcomes into the alerts and runbooks
  from work item 3.

**Acceptance:**

- On disposable `kind`, the backup Job writes a verified archive, the offsite
  copy matches its SHA-256, and the restore drill recovers the expected Alembic
  revision and representative application rows into a scratch database.
- A truncated or corrupted archive or a failed upload makes the backup or drill
  fail and raises the configured alert; the live database is untouched.
- Retention dry-run reports candidates without deleting; a controlled prune
  deletes only expired rows and blobs and leaves unexpired records and audit
  evidence intact. No retention Job runs by default.

#### 5. Scale limits and edge protection

- Add and validate ingress-level API rate limiting for staging and production
  using the ingress-nginx rate-limit annotations with conservative,
  operator-tunable defaults. Document that this complements rather than
  replaces the per-process API limiter and that multi-replica ingress
  controllers still require a shared edge limit at the load balancer or
  provider.
- Document supported API and worker replica guidance, `/metrics`
  authentication requirements, and the operator actions required before
  horizontal scaling. Do not add Redis or another stateful dependency solely
  for rate limiting in this phase.
- Add config validation so rate-limit annotations cannot be removed or set
  to unlimited values silently, and extend the disposable-cluster acceptance
  checks to cover throttling.

**Acceptance:**

- On disposable `kind` with the ingress controller, a request burst above the
  configured limit receives throttling responses while normal traffic
  succeeds, and the limiter behavior is documented without widening API
  exposure.
- `scripts/validate_manifests.py` rejects missing or unlimited edge rate-limit
  annotations in staging and production.
- The operations runbook accurately describes current rate-limit and replica
  boundaries without claiming cluster-wide protection from the in-process
  limiter.

### Out of scope

- Automatic sync or auto-merge for `aida-production` or
  `aida-policies-enforce`.
- Real cloud infrastructure provisioning, managed PostgreSQL/S3, DNS/TLS
  certificate issuance, or executing a restore against production data.
- New scanners, LLM/model behavior changes, inter-procedural taint-engine
  work, real-repository detection benchmarking, or OpenSSF Scorecard. Keep
  those as separate follow-ups rather than mixing them into operations
  acceptance.
- Replacing the per-process rate limiter with Redis or a new stateful
  dependency, or adding a second observability stack.
- Treating forwarded PolicyReports as the historical system of record or
  replacing signed receipts.

### Acceptance criteria

Phase 6 is complete only when all of the following are recorded:

1. The five work packages have CI, validator, or policy-test coverage, and the
   existing `quality`, `service`, `custom-scan`, `supply-chain`, `container`,
   and `manifests` jobs stay green.
2. A disposable `kind` run demonstrates scheduled PolicyReport forwarding,
   alert delivery and recovery for an injected failure, creation of a
   digest-bump PR, promotion-gate rejection and acceptance, offsite backup copy
   with a scratch restore, dry-run and controlled retention, rollback, and edge
   throttling.
3. Evidence, commands, tool and chart versions, image digests, and limitations
   are appended to `docs/phase6-acceptance.md` without rewriting historical
   Phase 5 records. Operational procedures and alert runbooks live in
   `docs/phase6-operations.md` and are linked from
   `docs/phase5-kubernetes.md` and `docs/phase4-service.md`.
4. Production prerequisites remain explicit: real ingress hostnames/TLS,
   `ClusterSecretStore`, managed PostgreSQL/S3, narrowed egress CIDRs,
   provider backups/PITR, RPO/RTO, and operator approval. No document claims a
   live production deployment from disposable-cluster evidence.

### Implementation status

Phase 6 is **in progress**. Work item 1 (automated in-cluster PolicyReport
forwarding) and work item 2 (post-publication digest-bump PR workflow, live
`PolicyReport` promotion gate `scripts/check_policy_reports.py`, production
readiness preflight `scripts/check_production_readiness.py`, and reviewed
digest rollback; Argo CD status alerts remain in work item 3) are implemented
with disposable-`kind` acceptance evidence recorded in
[`docs/phase6-acceptance.md`](docs/phase6-acceptance.md) and operating
procedures in [`docs/phase6-operations.md`](docs/phase6-operations.md).
Alert rules and delivery remain in work item 3, and production sync remains
manual. Work items 3-5 (observability/alert delivery + Argo CD alerts,
backup/DR/retention, and edge/scale) are still planned and have not been
implemented or accepted.

## Phase 7 - Product Adoption and Developer Workflow

**Goal:** Turn the usable service into a day-to-day product: a secure
React/TypeScript SPA served by FastAPI, browser sign-in, GitHub pull-request
checks, diff-aware decisions, broader detection coverage, and multi-replica
readiness. Real cloud production launch remains deferred and operator-owned.

**Status (2026-12-29):** In progress. Work item 1 Slice 1 (secure
React/TypeScript SPA delivery at `/app/`, local/OIDC sign-in, cookie+CSRF
session auth, audit storage/view, and the read-only overview shell) is
implemented and locally verified; interactive management screens and work items
2–5 remain planned. See [`docs/phase7-plan.md`](docs/phase7-plan.md) for the
full work items, locked architecture decisions, acceptance criteria, and
explicit exclusions, and [`docs/phase7-acceptance.md`](docs/phase7-acceptance.md)
for recorded Slice 1 evidence.

Work items:

1. Browser authentication and React/TypeScript SPA built with Vite and served
   same-origin by FastAPI (`/app/`), with OIDC PKCE, HttpOnly session cookies,
   CSRF protection, CSP, and scan/triage/override/evidence/policy/member UI
   (Slice 1: sign-in, overview/audit, secure delivery; management screens
   remaining).
2. GitHub App pull-request integration with signed webhooks, repository
   mapping, scans at the PR head SHA, and check-run annotations.
3. Diff-aware scanning and baselines that classify introduced, pre-existing,
   and resolved findings without silently treating unknown bases as clean.
4. Infrastructure-as-code and dependency detection coverage with offline
   fixtures, SARIF mappings, and updated benchmark evidence.
5. Shared multi-replica rate-limit/revocation state plus load/soak and scaling
   guidance.

Out of scope: real cloud production provisioning, auto-sync or auto-merge for
production/enforcement, rewriting the Python service in Node.js, runtime
agents, and LLM-approved high-risk changes. Production and
`aida-policies-enforce` remain manually synced.

## Suggested Repository Layout

```text
.github/workflows/              # CI, scheduled scan, release/provenance
deploy/
  kubernetes/                   # Kustomize base, overlays, and data components
  kyverno/                      # Audit and enforce policies plus CLI tests
  argocd/                       # AppProject and Applications
docs/
  threat-model.md
  security-receipts.md
  benchmark-results.md
src/security_py/
  reporters/sarif.py
  receipts/                      # Schema, generation, verification
  api/                           # Added in Phase 4
  workers/                       # Added in Phase 4
tests/
  fixtures/adversarial/
  benchmark/
```

## What Not to Add Yet

- Do not deploy Kubernetes merely to claim cloud-native status.
- Do not add Snyk, SonarQube, Semgrep, CodeQL, Trivy, and several dashboards at
  once. Begin with this scanner, CodeQL, and Trivy; evaluate overlap using the
  benchmark.
- Do not let the LLM auto-approve code based on confidence alone.
- Do not describe a local SQLite hash chain as immutable cryptographic identity.
- Do not promise zero false negatives; publish measured detection coverage.
- Do not auto-merge image digest updates, auto-sync production, or treat
  forwarded PolicyReports as the historical system of record.

## Recommended Implementation Order

1. Phase 0: packaging, licence, tests, quality baseline.
2. Phase 1: CI, custom SARIF exporter, branch protection.
3. Phase 2: adversarial benchmark and taint-engine improvements.
4. Phase 3: Trivy, SBOM, signed receipts, and SLSA provenance.
5. Phase 4: FastAPI, PostgreSQL, workers, dashboard, OpenTelemetry.
6. Phase 5: Docker Compose, Helm/Argo CD, Kubernetes, Kyverno.
7. Phase 6: automated PolicyReport forwarding, promotion gates, alerting and
   runbooks, backup/restore/retention, and edge rate-limit hardening.
8. Phase 7: React/TypeScript SPA and sign-in, GitHub PR gate, diff-aware
   scanning, IaC/dependency coverage, and multi-replica readiness.

## References

- [GitHub SARIF upload documentation](https://docs.github.com/en/code-security/how-tos/find-and-fix-code-vulnerabilities/integrate-with-existing-tools/upload-sarif-file)
- [Trivy repository scanning](https://trivy.dev/docs/dev/target/repository/)
- [SLSA provenance](https://slsa.dev/spec/v1.2/provenance)
- [Kyverno policy reports](https://kyverno.io/docs/guides/reports/)
- [Kyverno image validation](https://kyverno.io/docs/policy-types/image-validating-policy/)
- [OpenSSF Scorecard](https://github.com/ossf/scorecard/blob/main/README.md)
