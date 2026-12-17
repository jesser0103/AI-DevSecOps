# AI DevSecOps Implementation Roadmap

## Purpose

Turn the current Python security-scanner prototype into a trustworthy AI DevSecOps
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
attestation, pod-security, and workload-baseline rules in production after an
audit period. Production uses External Secrets Operator with a managed
`ClusterSecretStore`, external PostgreSQL and S3, provider-managed backups,
HSTS/TLS ingress hardening, and restricted egress; development and staging ship
an in-cluster PostgreSQL backup CronJob/PVC. Kyverno enforcement of the new
image receipt attestation is staged for the next signed `main` digest pin, and
production ingress hosts, egress CIDRs, and the `ClusterSecretStore` remain
explicit operator prerequisites.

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

## Recommended Implementation Order

1. Phase 0: packaging, licence, tests, quality baseline.
2. Phase 1: CI, custom SARIF exporter, branch protection.
3. Phase 2: adversarial benchmark and taint-engine improvements.
4. Phase 3: Trivy, SBOM, signed receipts, and SLSA provenance.
5. Phase 4: FastAPI, PostgreSQL, workers, dashboard, OpenTelemetry.
6. Phase 5: Docker Compose, Helm/Argo CD, Kubernetes, Kyverno.

## References

- [GitHub SARIF upload documentation](https://docs.github.com/en/code-security/how-tos/find-and-fix-code-vulnerabilities/integrate-with-existing-tools/upload-sarif-file)
- [Trivy repository scanning](https://trivy.dev/docs/dev/target/repository/)
- [SLSA provenance](https://slsa.dev/spec/v1.2/provenance)
- [Kyverno policy reports](https://kyverno.io/docs/guides/reports/)
- [Kyverno image validation](https://kyverno.io/docs/policy-types/image-validating-policy/)
- [OpenSSF Scorecard](https://github.com/ossf/scorecard/blob/main/README.md)
