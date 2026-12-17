# Security Receipts & Supply-Chain Verification

A security receipt is a portable, digest-backed record that connects one source
revision to the exact scan reports, SBOM, and distribution artifacts produced
from it. It answers the Phase 3 question:

> Which artifact was built from which commit, what did the scanners find, and
> can the recorded evidence be verified without trusting the database?

The implementation lives in [`src/security_py/receipts/`](../src/security_py/receipts/).
`scripts/create_security_receipt.py` remains a thin compatibility wrapper for
existing CI integrations. See [threat-model.md](threat-model.md) for the trust
boundaries and residual risks behind this evidence.

## Receipt schema (`schema_version` 1.0)

Receipts are JSON objects. Example:

```json
{
  "schema_version": "1.0",
  "commit_sha": "5bb9ad0d6f1c4f0f9a8d7e6c5b4a39281706f5e4",
  "source_tree_digest": "sha256:...",
  "scanner": {
    "version": "security_py 1.0.0; Trivy 0.70.0",
    "rule_bundle_digest": "sha256:..."
  },
  "model": {
    "name": "not-invoked",
    "digest": null,
    "policy_version": null
  },
  "reports": {
    "sarif_digest": "sha256:...",
    "trivy_sarif_digest": "sha256:...",
    "sbom_digest": "sha256:..."
  },
  "artifacts": {
    "security_py-1.0.0-py3-none-any.whl": "sha256:...",
    "security_py-1.0.0.tar.gz": "sha256:..."
  },
  "decision": "APPROVE",
  "overrides": [],
  "created_at": "2026-12-08T18:00:00+00:00",
  "receipt_digest": "sha256:..."
}
```

| Field | Meaning |
|---|---|
| `commit_sha` | Lowercase hex commit that produced the artifacts. CI passes `$GITHUB_SHA`. |
| `source_tree_digest` | `sha256:` digest of `git archive --format=tar HEAD`. |
| `scanner.version` | Scanner package version plus the Trivy version used. |
| `scanner.rule_bundle_digest` | `sha256:` digest of `git archive HEAD src/security_py`. |
| `model` | `{"name": "not-invoked", ...}` while the LLM auditor is disabled. |
| `reports` | SHA-256 digests of the custom SARIF, Trivy SARIF, and CycloneDX SBOM. |
| `artifacts` | Map of filename to SHA-256 digest for every wheel/sdist. |
| `decision` | `APPROVE`, `BLOCK`, or `MANUAL_REVIEW`. |
| `overrides` | Active, time-bound suppressions captured at receipt creation. |
| `created_at` | RFC-3339 UTC timestamp. |
| `receipt_digest` | Canonical SHA-256 self-digest over every other field. |

All digests are lowercase `sha256:<64 hex characters>` strings.

## Decision derivation

The decision is derived from the SARIF outputs, not hardcoded:

1. Both the custom scanner SARIF and the Trivy SARIF are parsed.
2. A result blocks when `properties.severity` is `HIGH` or `CRITICAL`, or when
   the SARIF `level` is `error`.
3. Any blocking result makes the decision `BLOCK`.
4. Otherwise, any non-blocking result makes the decision `MANUAL_REVIEW`.
5. No results in either report yields `APPROVE`.

`--strict-sarif` makes creation fail when either report is missing, is not valid
JSON, or has no `runs` list. The CI attest job uses this flag so a malformed
scan cannot silently produce an APPROVE receipt.

An explicit `--decision` override is allowed, but verification rejects a recorded
decision that downgrades SARIF blocking findings and rejects `APPROVE` when
review-required findings exist without overrides.

## Overrides and time-bound suppressions

Pass `--suppressions <file>` to capture active suppressions as overrides. Strict
suppression loading requires `rule_id`, a scoped `file_pattern`, `owner`,
`reason`, a future `expires_at`, and a non-placeholder `ticket`; repo-wide
wildcards are rejected. Each override records:

| Field | Meaning |
|---|---|
| `type` | `suppression` for loaded suppressions. |
| `identity` | Suppression owner. |
| `justification` | Suppression reason. |
| `ticket` | Tracking reference (placeholders rejected). |
| `expires_at` | RFC-3339 UTC expiry. |
| `decision` | `SUPPRESS_ALLOW`, `SUPPRESSED`, or `EXPIRED`. |
| `rule_id`, `file_pattern`, `file`, `line` | Optional finding scope. |

Verification fails if an allowing override was already expired at
`created_at`, even when the receipt is re-hashed. This keeps waivers bounded
rather than permanent.

## Create a receipt

CI-compatible script (same flags as before):

```bash
python scripts/create_security_receipt.py \
  --commit-sha "$GITHUB_SHA" \
  --trivy-version 0.70.0 \
  --artifact dist/*.whl \
  --artifact dist/*.tar.gz \
  --custom-sarif security-results.sarif \
  --trivy-sarif trivy-results.sarif \
  --sbom sbom.cdx.json \
  --suppressions suppressions.json \
  --strict-sarif \
  --output security-receipt.json
```

Package CLI:

```bash
python -m security_py.receipts create \
  --commit-sha "$GITHUB_SHA" \
  --trivy-version 0.70.0 \
  --artifact dist/*.whl \
  --artifact dist/*.tar.gz \
  --custom-sarif security-results.sarif \
  --trivy-sarif trivy-results.sarif \
  --sbom sbom.cdx.json \
  --strict-sarif \
  --output security-receipt.json
```

## Verify a receipt

```bash
python -m security_py.receipts verify \
  --receipt security-receipt.json \
  --commit-sha "$GITHUB_SHA" \
  --artifact dist/*.whl \
  --artifact dist/*.tar.gz \
  --custom-sarif security-results.sarif \
  --trivy-sarif trivy-results.sarif \
  --sbom sbom.cdx.json
```

The command prints a JSON result and exits non-zero when verification fails:

```json
{
  "valid": true,
  "decision": "APPROVE",
  "verified_reports": ["sarif_digest", "trivy_sarif_digest", "sbom_digest"],
  "verified_artifacts": ["security_py-1.0.0-py3-none-any.whl", "security_py-1.0.0.tar.gz"],
  "errors": []
}
```

Python API:

```python
from pathlib import Path

from security_py.receipts import load_and_verify_receipt

result = load_and_verify_receipt(
    Path("security-receipt.json"),
    artifacts=[Path("dist/security_py-1.0.0-py3-none-any.whl")],
    custom_sarif=Path("security-results.sarif"),
    trivy_sarif=Path("trivy-results.sarif"),
    sbom=Path("sbom.cdx.json"),
    expected_commit_sha="5bb9ad0d6f1c4f0f9a8d7e6c5b4a39281706f5e4",
)
if not result.valid:
    raise SystemExit("\n".join(result.errors))
```

Verification checks:

- `schema_version`, digest formats, and the allowed decision values;
- the canonical `receipt_digest` (silent field edits fail);
- expected commit SHA when provided;
- SHA-256 of every provided wheel, sdist, SARIF, and SBOM;
- that provided artifacts exactly match the recorded artifact set;
- override identity, justification, ticket, expiry, and decision;
- consistency between the decision and any provided SARIF findings.

## CI integration

The `attest` job in [`.github/workflows/ci.yml`](../.github/workflows/ci.yml)
runs only for trusted pushes to `main` and version tags. It:

1. downloads the built distributions, custom SARIF, and Trivy SARIF;
2. generates a CycloneDX SBOM from `uv.lock`;
3. creates the receipt with `--strict-sarif`;
4. runs `python -m security_py.receipts verify` before anything is attested;
5. attests build provenance, the SBOM, and the receipt with GitHub
   `actions/attest`;
6. uploads the SBOM and receipt as the `security-evidence-<sha>` artifact.

The `supply-chain` job also runs `pip-audit` against the locked runtime
dependency graph and Trivy against the repository, secrets, licences, and
configuration. `.github/dependabot.yml` opens grouped weekly PRs for `uv`
dependencies and GitHub Actions.

## Release assets

Pushing a `v*` tag runs the same gate and then executes the `release` job,
which creates (or updates) a GitHub Release with:

- the wheel and source distribution;
- `sbom.cdx.json`;
- `security-receipt.json`;
- the custom scanner SARIF report;
- the Trivy SARIF report.

Download and inspect the evidence with:

```bash
gh release download v1.0.0 --repo <owner>/<repository> --dir release-assets
python -m security_py.receipts verify \
  --receipt release-assets/security-receipt.json \
  --commit-sha "$GITHUB_SHA" \
  --artifact release-assets/*.whl \
  --artifact release-assets/*.tar.gz \
  --custom-sarif release-assets/security-results.sarif \
  --trivy-sarif release-assets/trivy-results.sarif \
  --sbom release-assets/sbom.cdx.json
```

The release job is idempotent: re-running it uploads the evidence again with
`gh release upload --clobber` rather than failing on an existing release.

## Tamper model and limitations

The self-digest and file digests detect accidental corruption and silent edits
to the receipt or evidence. They are **not a signature**: anyone who can rewrite
the receipt can recompute `receipt_digest`. Trust comes from the GitHub
attestation (or an explicit signature) bound to the workflow identity.

- The receipt proves what CI recorded; it does not prove the scanner had no
  false negatives.
- Digests are computed over the exact files provided. Re-zipping an identical
  wheel changes its digest and correctly fails verification.
- Trivy/SARIF inputs are treated as untrusted JSON; malformed reports fail
  strict creation rather than being interpreted as a pass.
- The SQLite SOC ledger remains a local audit store. The signed receipt and its
  attestation are the portable evidence.
- Container image evidence uses a separate image security receipt
  (`security_py.receipts.image`) that binds the published digest, SBOM, and
  provenance; see [`phase5-supply-chain.md`](phase5-supply-chain.md).

## Verify GitHub attestations

With the GitHub CLI authenticated to the repository:

```bash
# Build provenance attached to each distribution
gh attestation verify dist/security_py-1.0.0-py3-none-any.whl \
  --repo <owner>/<repository> \
  --signer-workflow <owner>/<repository>/.github/workflows/ci.yml

# SBOM attestation (CycloneDX predicate)
gh attestation verify dist/security_py-1.0.0-py3-none-any.whl \
  --repo <owner>/<repository> \
  --predicate-type https://cyclonedx.org/bom \
  --signer-workflow <owner>/<repository>/.github/workflows/ci.yml
```

The receipt is attached as a custom predicate. List attestations and filter by
predicate type:

```bash
gh attestation list --repo <owner>/<repository>
gh attestation verify dist/security_py-1.0.0-py3-none-any.whl \
  --repo <owner>/<repository> \
  --predicate-type https://ai-devsecops.dev/attestations/security-receipt/v1 \
  --signer-workflow <owner>/<repository>/.github/workflows/ci.yml
```

Verification proves the artifact, SBOM, and receipt were attested by this
repository's workflow identity through Sigstore-backed GitHub attestations
(SLSA build provenance when the build platform provides it).

### Optional keyless Cosign signing

If a release process needs signatures outside GitHub attestations, sign the
receipt as a blob with keyless Cosign:

```bash
cosign sign-blob --yes security-receipt.json \
  --bundle security-receipt.sigstore.json

cosign verify-blob security-receipt.json \
  --bundle security-receipt.sigstore.json \
  --certificate-identity-regexp \
    'https://github.com/<owner>/<repository>/.github/workflows/ci.yml@refs/heads/main' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Cosign is not wired into the current workflow; GitHub attestations are the
default signing path. If Cosign is adopted, store the `.sigstore.json` bundle
with the receipt and verify both the blob signature and every recorded digest.

## Troubleshooting

| Failure | Cause |
|---|---|
| `receipt_digest mismatch` | Receipt JSON was edited after creation. Regenerate it from the evidence. |
| `Digest mismatch for reports.*` | SARIF or SBOM changed or was replaced. |
| `Artifact digest mismatch` | Distribution bytes differ from the recorded build. |
| `Missing expected distribution artifacts` | Verification was given a different artifact set. |
| `Receipt decision must be 'BLOCK'` | A recorded decision downgrades HIGH/CRITICAL or `error` results. |
| `Receipt decision 'APPROVE' contradicts findings requiring review` | Review-level findings exist and no overrides are recorded. |
| `Unsupported schema_version` | Receipt was produced by an incompatible version. |
| `Expected valid SARIF JSON` | `--strict-sarif` was used with a missing or malformed report. |
