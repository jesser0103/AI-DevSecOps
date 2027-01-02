# Phase 5: Container and deployment

Phase 5 turns the shared service into a repeatable deployment. This document
covers Steps 1 and 2:

1. a multi-stage service image for both the API and worker;
2. a local Docker Compose stack with PostgreSQL and an optional Ollama profile.

Kubernetes, GitOps, and Kyverno enforcement are covered in
[`phase5-kubernetes.md`](phase5-kubernetes.md).

## Service image

Build the image from the repository root:

```bash
docker build -f docker/service.Dockerfile -t aida-service:local .
```

The image:

- builds the static React/TypeScript SPA in a digest-pinned Node 22 stage with
  `npm ci` and `npm run build`; copies only `frontend/dist` into the Python
  runtime image (`/app/frontend/dist`) with no Node.js runtime;
- uses a digest-pinned Python 3.12 base and a digest-pinned `uv` installer;
- installs the locked `service` extra without build tools in the runtime layer;
- runs as UID/GID `65532`; Compose additionally drops all capabilities, enables
  `no-new-privileges`, and makes the root filesystem read-only;
- applies available Debian security upgrades in the runtime layer, then
  installs only `ca-certificates`, `git`, and `openssh-client` for queued
  clones;
- expects writable `/data/artifacts`, `/data/workspaces`, and `/data/checkouts`
  mounts when the root filesystem is read-only;
- serves the API by default, while the worker uses the same image with
  `security-worker`.

`docker/scanner.Dockerfile` remains the image used by the optional Docker
sandbox. The Compose stack uses the `process` sandbox because it does not mount
a Docker socket.

## Compose quick start

```bash
cp .env.example .env
# Replace JWT_SECRET with a random value, for example:
python -c "import secrets; print(secrets.token_urlsafe(48))"

docker compose up -d --build
docker compose --profile tools run --rm bootstrap
uv run python scripts/compose_smoke.py
```

`bootstrap` creates a tenant named by `AIDA_TENANT` (`demo` by default) and an
administrator named by `AIDA_ADMIN_SUBJECT` (`demo-admin` by default). Run it
once. Re-running it fails because the tenant already exists.

The smoke test's browser flow requires a Chromium-based browser on the host.
Install Chrome, Chromium, or Edge, or set `AIDA_BROWSER_BIN` (or pass
`--browser`) to its executable path.

The smoke test:

- checks `/healthz` and `/readyz`;
- registers the read-only fixture at `/data/checkouts/smoke`;
- submits a scan and waits for the worker;
- confirms the vulnerable fixture is blocked;
- verifies `evidence_verified` and `/receipts/{job}/verify`;
- lists and downloads the SARIF artifact;
- checks the SPA shell, security headers, hashed asset caching, deep-link
  fallback, and missing-asset `404` under `/app/`;
- signs in through the local browser exchange, verifies `HttpOnly` cookies,
  `/api/v1/me/tenants`, and CSRF token lifecycle;
- confirms the legacy `/dashboard/{tenant}` still renders;
- exercises a cookie+CSRF member mutation and confirms the audit trail does not
  leak tokens or CSRF values;
- confirms logout requires CSRF and clears session/CSRF cookies;
- drives the built SPA in a headless Chromium-based browser over the Chrome
  DevTools Protocol (Chrome, Chromium, or Edge auto-discovered; override with
  `AIDA_BROWSER_BIN` or `--browser`): signs in with the local token, submits a
  scan from the Scans page, waits for `BLOCK` and verified evidence, clicks
  Verify evidence, and downloads and validates the SARIF artifact JSON.

Expected output ends with:

```text
Compose smoke test passed.
```

If port 8080 is already reserved on the host, set a free `API_PORT` in `.env`
and point the smoke test at the same URL:

```bash
API_PORT=18080 docker compose up -d
uv run python scripts/compose_smoke.py --base-url http://127.0.0.1:18080
```

Stop the stack with:

```bash
docker compose down
# Add -v to remove the PostgreSQL, artifact, workspace, and checkout volumes.
```

## Services

| Service | Purpose | Host access |
|---------|---------|-------------|
| `postgres` | PostgreSQL 16 with a healthcheck and persistent `pgdata` volume | internal only |
| `migrate` | one-shot Alembic migration before API/worker start | none |
| `api` | FastAPI SPA (`/app/`), legacy dashboard, and HTTP API | `http://127.0.0.1:${API_PORT:-8080}` |
| `worker` | queue consumer and scanner | none; metrics port is internal |
| `bootstrap` | one-shot tenant and administrator creation | profile `tools` |
| `ollama` | optional local model runtime | profile `llm`, bound to `127.0.0.1` |

API and worker share the `artifacts`, `workspaces`, and `checkouts` volumes.
The API is published on `127.0.0.1` only. The smoke fixture is mounted read-only
at `/data/checkouts/smoke`. The worker clones `clone_url` repositories into the
workspace volume and cleans them after each attempt.

## Optional local Ollama

```bash
docker compose --profile llm up -d ollama
docker compose exec ollama ollama pull deepseek-r1:14b
LLM_ENABLED=true docker compose up -d --force-recreate worker
```

The worker uses `LLM_BASE_URL=http://ollama:11434` by default. Layer 4 remains
disabled unless `LLM_ENABLED=true`, and the model must already exist in Ollama.
Model digests are recorded in evidence exactly as in the non-container setup.

## Security notes

- `.env` is gitignored. Commit only `.env.example`; never commit a real
  `JWT_SECRET` or database URL with credentials.
- Compose is a local development stack. It uses HTTP, a fixed local PostgreSQL
  password, `SESSION_COOKIE_SECURE=false` by default, and `DEV_LOGIN=true` from
  `.env.example` so the local sign-in exchange and smoke test work. Set
  `DEV_LOGIN=false` and configure OIDC (with client secrets from secret
  management) for shared environments; the Kubernetes base ConfigMap explicitly
  disables local dev login. Terminate TLS and use secret-managed credentials for
  shared environments.
- The API and worker run with a read-only root filesystem, a small `noexec`
  `/tmp`, `no-new-privileges`, and all Linux capabilities dropped.
- PostgreSQL is not published to the host. Use `docker compose exec postgres
  psql -U aida -d aida` for local inspection.
- The optional Docker sandbox is not enabled in this stack because it requires
  access to the host Docker daemon. Use the process sandbox only for trusted
  checkouts; untrusted repositories need a sandbox strategy before production.

## CI

The `container` CI job:

- validates the Compose file with `docker compose config`;
- builds `docker/service.Dockerfile`;
- verifies the `security-admin` and `security-worker` entrypoints;
- scans Dockerfiles and Compose with Trivy and uploads the HIGH/CRITICAL copy
  of its SARIF to code scanning while retaining the full report artifact;
- scans the image with Trivy and uploads the HIGH/CRITICAL copy of its SARIF to
  code scanning while retaining the full report artifact;
- fails on unresolved CRITICAL image findings;
- generates and uploads a CycloneDX image SBOM;
- starts the Compose stack, bootstraps a tenant, and runs the end-to-end smoke
  test.

The image scan is separate from the existing repository, dependency, and
Python-distribution supply-chain jobs. The `frontend` CI job runs the locked
install, TypeScript check, ESLint, Vitest, production build, and production
dependency audit; `publish-image` depends on it.

Published `main` and version-tag images, Cosign keyless signatures, SBOMs, and
provenance are documented in
[`phase5-supply-chain.md`](phase5-supply-chain.md).

## Kubernetes and GitOps

The Kubernetes path is implemented in
[`phase5-kubernetes.md`](phase5-kubernetes.md): Kustomize overlays for
development, staging, and production; in-cluster PostgreSQL and S3-compatible
object storage for development/staging; Argo CD applications; digest-pinned
images; and Kyverno audit-to-enforce promotion. The `manifests` CI job builds
every overlay, validates the security contract, runs `kubeconform`, and executes
the Kyverno policy tests before any image can be published.
