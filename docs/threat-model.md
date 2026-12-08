# Threat Model — AI DevSecOps

This document describes what the platform protects, where trust boundaries sit,
and which threats the current implementation addresses or leaves open. It is a
living model: update it when a layer, CI gate, or evidence path changes.

## Scope

In scope:

- the Python scanner (`src/security_py/`) and its CLI;
- the GitHub Actions gate in `.github/workflows/ci.yml`;
- SARIF, SBOM, and security-receipt evidence;
- the optional LLM auditor and its model supply chain;
- the local SQLite SOC ledger.

Out of scope for the current phase:

- a shared API, PostgreSQL, and queue/worker service (Phase 4);
- container, Helm, and Kubernetes admission enforcement (Phase 5);
- runtime workload protection after deployment.

## Assets

| Asset | Why it matters |
|---|---|
| Source code and diffs | Contains vulnerabilities, secrets, and proprietary logic. |
| Built wheel/sdist | What users actually install and deploy. |
| CI workflow and OIDC identity | Whoever controls it can attest arbitrary evidence. |
| SARIF and SBOM reports | Evidence used to make the merge/release decision. |
| Security receipt | Binds commit, scanner, reports, artifacts, decision, and overrides. |
| Overrides/suppressions | Can silently hide risk if unbounded or unowned. |
| SOC ledger | Local audit trail and provenance history. |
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
GitHub Actions (trusted refs only)
  ├─ quality / custom scan
  ├─ Trivy + pip-audit
  ├─ build
  └─ receipt + GitHub attestations (Sigstore-backed OIDC identity)
        │
        ▼
GitHub Release + downloaded evidence
        │
        ▼
Consumer verifies receipt digests and attestation
```

- Source, SARIF, SBOM, and receipt JSON are **untrusted input** to every parser
  and must not be interpreted as instructions.
- GitHub Actions on `main` and `v*` tags is the trusted signing boundary.
  Pull-request workflows are not allowed to publish attestations.
- The local SQLite ledger is on the developer workstation; it is not a shared
  source of truth.
- The LLM is advisory. It must never independently approve high-risk changes.

## Actors

| Actor | Capability |
|---|---|
| External attacker | Opens pull requests, publishes malicious dependencies, probes public assets. |
| Malicious insider / compromised account | Pushes branches, edits workflows, accesses secrets. |
| Compromised CI dependency | Runs arbitrary code inside the trusted workflow. |
| AI coding agent | Produces source and tool calls at high volume; may be manipulated by prompt injection. |
| Security reviewer | Grants or denies overrides; may make mistakes. |
| Consumer of a release | Downloads artifacts and evidence; must verify them. |

## Threats and controls

| ID | Threat | Current controls | Residual risk |
|---|---|---|---|
| T1 | Vulnerable or malicious code is merged | Required PR checks (`quality`, `custom-scan`, `supply-chain`, `build`), branch protection, deterministic + AST scanning, SARIF annotations. | Scanner false negatives; rules cover known patterns, not all logic flaws. |
| T2 | Scanner is bypassed by obfuscation | Layered regex/AST/shell analysis, adversarial corpus, property-based tests, published limitations. | Synthetic 22-case corpus is not real-world prevalence; dynamic constructs are not modeled. |
| T3 | Release artifact is swapped after build | SHA-256 digests in the receipt; GitHub build provenance; artifact retention. | Verification fails if the consumer skips it; digest algorithm is not a signature by itself. |
| T4 | Receipt or decision is silently changed | Canonical `receipt_digest`, report/artifact digest checks, SARIF-derived decision consistency, rejection of `BLOCK` downgrades, GitHub attestation of the receipt predicate. | A party who can rewrite and re-hash the receipt can change fields not cross-checked; the attestation must be retrieved and compared for strong proof. |
| T5 | Override hides a finding indefinitely | Strict schema, scoped file pattern, required owner/reason/ticket, future expiry, expired overrides rejected, overrides captured in the receipt. | A reviewer can still approve a bad waiver; audit and expiry review are required. |
| T6 | Compromised dependency enters the build | `uv.lock` with hashes, Trivy vulnerability/secret/licence/misconfig scan, `pip-audit` against the locked runtime graph, Dependabot. | Newly disclosed vulnerabilities and malicious maintainer releases are not instantly detected. |
| T7 | Workflow supply-chain compromise | Third-party actions pinned by full commit SHA, minimum token permissions, no attestations on pull requests, trusted `main`/tag only. | A compromised pinned action or GitHub itself remains trusted. |
| T8 | Secret leakage to logs or LLM | Deterministic secret rules, secret redaction policy for prompts, LLM exclusions, no raw prompt/response persistence in the design. | Redaction can miss novel secret formats; local model handling must be configured correctly. |
| T9 | Prompt injection in scanned source | Source is delimited as untrusted data, structured output required, LLM cannot override deterministic HIGH/CRITICAL findings or auto-approve. | LLM output remains probabilistic; contextual manipulation is possible. |
| T10 | Model substitution or corruption | Optional `scripts/model_verify.py` digest/canary check and local Ollama endpoint. | Model verification is not yet mandatory in CI; local endpoint trust is operator-controlled. |
| T11 | Local ledger tampering | Hash-chained scan records and provenance verification. | SQLite is local and not immutable; signed receipts are the portable evidence, not the database. |
| T12 | CI identity or token abuse | Least-privilege job permissions, `id-token` only in the attest job, trusted-ref condition, environment-scoped secrets. | A compromised repository admin can change workflows; protect the default branch and review workflow changes. |

## LLM-specific policy summary

- Invoke the LLM only for ambiguous, high-risk, or explicitly requested cases.
- Never send excluded files, raw secret values, or entire repositories.
- Redact detected secrets and use bounded code context.
- Treat source as data, not instructions; require structured output.
- A deterministic CRITICAL finding blocks without waiting for the model.
- An LLM “safe” verdict never overrides a deterministic HIGH/CRITICAL finding.
- Record model name/digest, prompt-policy version, input/output hashes, latency,
  cache status, redaction count, and decision as evidence.

## Evidence trust chain

1. Build produces `dist/*.whl` and `dist/*.tar.gz`.
2. `security-validator` emits custom SARIF; Trivy emits supply-chain SARIF.
3. Trivy emits a CycloneDX SBOM from `uv.lock`.
4. The receipt records commit, source tree digest, rule-bundle digest, report
   digests, artifact digests, decision, and overrides.
5. `security_py.receipts verify` re-checks the receipt before signing.
6. GitHub attests build provenance, the SBOM, and the receipt predicate using
   the workflow's OIDC identity and Sigstore.
7. For `v*` tags, the release job publishes distributions plus all evidence.
8. Consumers run `gh attestation verify` and the receipt verifier before
   trusting the artifact.

## Known limitations

- The receipt self-digest is tamper-evident, not a signature. Prefer the GitHub
  attestation of the receipt predicate; keyless Cosign blob signing is documented
  as an optional hardening step but is not yet wired into the workflow.
- The taint engine is a single-file static approximation; inter-procedural,
  reflective, and dynamic behavior is not fully modeled.
- The adversarial benchmark uses hand-authored synthetic fixtures and must not
  be read as production accuracy.
- SQLite is a local audit store; shared deployment needs PostgreSQL and
  authenticated access (Phase 4).
- There is no runtime admission enforcement yet (Phase 5 Kyverno policies).

## Verification checklist

- [ ] Required PR checks are green and branch protection is active.
- [ ] Trivy has no HIGH/CRITICAL findings or has a time-bound accepted risk.
- [ ] `pip-audit` reports no known vulnerabilities in the locked runtime graph.
- [ ] The receipt decision matches the SARIF findings.
- [ ] Every artifact/report digest verifies.
- [ ] Overrides have an owner, ticket, reason, and future expiry.
- [ ] `gh attestation verify` succeeds for provenance, SBOM, and receipt.
- [ ] Release assets include the wheel, sdist, SARIF reports, SBOM, and receipt.
