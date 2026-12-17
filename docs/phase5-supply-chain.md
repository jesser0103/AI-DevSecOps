# Phase 5: Image publishing and supply-chain attestations

The service image is published to GHCR, signed keylessly with Sigstore/Cosign,
and carries a CycloneDX SBOM, SLSA provenance, and a digest-backed image
security receipt attestation. Publishing is gated on the full CI suite and the
container smoke test.

## Published image

Images are published as:

```text
ghcr.io/jesser0103/ai-devsecops
```

The publish job runs on pushes to `main` and on `v*` tags. It creates these
tags:

| Tag | When |
|-----|------|
| `sha-<full commit SHA>` | every publish |
| `main` | pushes to `main` |
| `latest` | pushes to `main` |
| `vX.Y.Z` | version tags |
| `X.Y.Z`, `X.Y` | version tags, derived from `vX.Y.Z` |

The digest, not a mutable tag, is the deployment artifact. The publish job
records a digest reference such as:

```text
ghcr.io/jesser0103/ai-devsecops@sha256:<digest>
```

and uploads it in the `service-image-evidence-<commit SHA>` workflow artifact.
On version tags the reference, SBOM, and provenance are also attached to the
GitHub release.

## Signing model

Signing uses Cosign keyless mode with the GitHub Actions OIDC token. No private
signing key is stored in the repository or in GitHub secrets. The publish job
requests `id-token: write`, Cosign obtains a short-lived Fulcio certificate, and
the signature is recorded in the Rekor transparency log.

The certificate identity is the workflow ref, for example:

```text
https://github.com/jesser0103/AI-DevSecOps/.github/workflows/ci.yml@refs/heads/main
```

The OIDC issuer is always:

```text
https://token.actions.githubusercontent.com
```

Consumers must verify both the identity and the issuer. A valid signature from
an unexpected workflow or branch is not sufficient.

## Attestations

Each published digest is signed and attested:

| Evidence | Source | Cosign type |
|----------|--------|-------------|
| Image signature | Cosign keyless | signature |
| CycloneDX SBOM | Trivy scan of the pushed digest | `cyclonedx` |
| SLSA v0.2 provenance | Buildx `provenance: mode=max` | `slsaprovenance` |
| Image security receipt | `security_py.receipts.image` | `https://ai-devsecops.dev/attestations/security-receipt/v1` |

The image security receipt binds the commit SHA, published digest, platform,
workflow identity, run ID, SBOM digest, and provenance digest. It is verified
locally before signing and is covered by the same keyless signature as the
image.

The provenance includes the BuildKit builder ID, pinned base-image material
digests, the Dockerfile entry point, and the Git revision. The publish job
extracts the provenance predicate produced by Buildx and signs it with Cosign;
it does not synthesize provenance separately from the build.

The job verifies its own signature and all three attestations immediately after
signing. A failed verification raises an error in Cosign and fails the
workflow.

## Verify an image

Set the digest reference and the expected identity for the ref that published
it:

```bash
IMAGE="ghcr.io/jesser0103/ai-devsecops@sha256:<digest>"
IDENTITY="https://github.com/jesser0103/AI-DevSecOps/.github/workflows/ci.yml@refs/heads/main"
ISSUER="https://token.actions.githubusercontent.com"
```

For an image published from a version tag, use the tag ref instead:

```bash
IDENTITY="https://github.com/jesser0103/AI-DevSecOps/.github/workflows/ci.yml@refs/tags/v1.0.0"
```

Verify the signature:

```bash
cosign verify \
  --certificate-identity "$IDENTITY" \
  --certificate-oidc-issuer "$ISSUER" \
  "$IMAGE"
```

Verify the SBOM attestation:

```bash
cosign verify-attestation --type cyclonedx \
  --certificate-identity "$IDENTITY" \
  --certificate-oidc-issuer "$ISSUER" \
  "$IMAGE"
```

Verify the provenance attestation:

```bash
cosign verify-attestation --type slsaprovenance \
  --certificate-identity "$IDENTITY" \
  --certificate-oidc-issuer "$ISSUER" \
  "$IMAGE"
```

Verify the image security receipt attestation:

```bash
cosign verify-attestation \
  --type https://ai-devsecops.dev/attestations/security-receipt/v1 \
  --certificate-identity "$IDENTITY" \
  --certificate-oidc-issuer "$ISSUER" \
  "$IMAGE"
```

To inspect an attestation payload:

```bash
cosign verify-attestation --type slsaprovenance \
  --certificate-identity "$IDENTITY" \
  --certificate-oidc-issuer "$ISSUER" \
  "$IMAGE" | jq -r '.payload' | base64 -d | jq
```

## Pulling the image

The repository is public, but a new GHCR package may start private. If the
package is private, authenticate before pulling:

```bash
echo "$GITHUB_TOKEN" | docker login ghcr.io -u "$GITHUB_USER" --password-stdin
docker pull ghcr.io/jesser0103/ai-devsecops@sha256:<digest>
```

Repository administrators can make the package public in the package settings.
Deployments should use the digest reference, for example in a Kubernetes
`image:` field or a Kustomize image pin.

## CI behavior

The `publish-image` job:

- waits for quality, service, custom-scan, supply-chain, and container jobs;
- builds `linux/amd64` with Buildx and pushes to GHCR;
- records the resulting digest and extracts BuildKit provenance;
- generates a CycloneDX SBOM from the pushed digest;
- creates and verifies the digest-backed image security receipt;
- signs the digest and attests the SBOM, provenance, and image security receipt with Cosign;
- verifies the signature and all three attestations;
- uploads the digest reference and evidence as a workflow artifact.

Pull requests and non-`main` branches do not publish. They use the existing
`container` job to build, scan, and smoke-test a local image. A manual
`workflow_dispatch` run from `main` republishes the current commit; release tags
can be re-run from the Actions UI. The workflow identity of the ref is what
Cosign records, so production verification should allow only the `main` and
release-tag identities.

## Current limits

- Only `linux/amd64` is published. Add multi-platform builds before deploying
  to ARM nodes, and attest each platform's provenance deliberately.
- `main` and `latest` tags are mutable; deploy by digest.
- The image is signed after it is pushed. Consumers must verify the digest they
  pull, not only the tag they requested.
- Production Kubernetes admission and Kyverno enforcement are documented in
  [`phase5-kubernetes.md`](phase5-kubernetes.md).
