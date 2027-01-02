# Phase 4: Shared scan service

Phase 4 wraps the existing five-layer scanner and the Phase 3 receipt verifier in
a tenant-scoped FastAPI service backed by PostgreSQL. It does **not** reimplement
scanning or evidence formats: workers call the same `SecurityValidator` pipeline,
and service evidence uses the same canonical digest helpers as release receipts.

```
┌──────────┐   JWT + tenant path    ┌──────────────────┐
│  client  │ ─────────────────────▶ │  FastAPI service │
└──────────┘                        │  RBAC + OpenAPI  │
                                    └────────┬─────────┘
                                             │ enqueue / query
                                    ┌────────▼─────────┐
                                    │    PostgreSQL    │
                                    │ jobs · findings  │
                                    │ overrides · proof│
                                    └────────▲─────────┘
                                             │ claim (SKIP LOCKED)
                                    ┌────────┴─────────┐
                                    │  scan worker(s)  │
                                    │  5-layer scanner │
                                    └──────────────────┘
```

## Components

| Component | Entry point | Responsibility |
|-----------|-------------|----------------|
| API | `security-service` | OpenAPI, JWT auth, tenant RBAC, queue submission, findings, overrides, evidence, dashboard |
| Worker | `security-worker` | Claims queued jobs, clones/checks out the queued commit, scans in the configured sandbox, runs optional Layer 4, stores SARIF blobs, findings, and evidence |
| Admin CLI | `security-admin` / `python -m security_py.service` | Schema migrations, tenant creation, membership management |
| Artifact storage | filesystem or S3 | Immutable SARIF/SBOM blobs referenced by digest; metadata stays in PostgreSQL |
| Dashboard | `GET /dashboard/{tenant}` | Server-rendered HTML for risk, blocking findings, model drift, expiring overrides, evidence health |

The API and worker are separate processes. Scale workers horizontally; each job
is claimed by exactly one worker.

## Quick start

PostgreSQL is the production backend. SQLite (`sqlite+aiosqlite://`) exists only
for offline tests.

```bash
# 1. Start PostgreSQL
docker run -d --name aida-postgres \
  -e POSTGRES_USER=aida \
  -e POSTGRES_PASSWORD=aida-test \
  -e POSTGRES_DB=aida \
  -p 5432:5432 postgres:16-alpine

# 2. Configure the service (shell examples)
export SECURITY_SERVICE_DATABASE_URL=postgresql+asyncpg://aida:aida-test@127.0.0.1:5432/aida
export SECURITY_SERVICE_JWT_SECRET="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')"
export SECURITY_SERVICE_JWT_ISSUER=https://issuer.example
export SECURITY_SERVICE_SCAN_ROOT=/srv/checkouts
export SECURITY_SERVICE_ARTIFACT_ROOT=/srv/aida-artifacts
export SECURITY_SERVICE_WORKSPACE_ROOT=/srv/aida-workspaces
export SECURITY_SERVICE_AUTO_CREATE_SCHEMA=true

# 3. Install and bootstrap
uv sync --extra dev --extra service
uv run security-admin init-db
uv run security-admin create-tenant \
  --slug acme --name "Acme Corp" --admin-subject alice

# 4. Run API and worker
uv run security-service --host 0.0.0.0 --port 8080
uv run security-worker
```

Local browser sessions over plain HTTP also need
`SECURITY_SERVICE_SESSION_COOKIE_SECURE=false`. Keep the cookie `Secure` in
production.

## Database migrations

Alembic revisions are packaged under `security_py/migrations`. Apply them with:

```bash
security-admin migrate        # or: security-admin init-db
```

`AUTO_CREATE_SCHEMA=true` runs the same migrations at API startup and is a
development convenience. Production deployments should migrate as a separate
step, keep `AUTO_CREATE_SCHEMA=false`, and back up the database first.
`alembic check` verifies that the models and migration history agree.

## Artifact storage

PostgreSQL stores artifact metadata, never the blob itself. The worker writes
the SARIF document for every successful scan; build pipelines can attach an SBOM
to a scan through the API. Each artifact is identified by a SHA-256 digest and
stored under a tenant/repository/scan-scoped key.

The default backend is the filesystem:

```bash
export SECURITY_SERVICE_ARTIFACT_BACKEND=filesystem
export SECURITY_SERVICE_ARTIFACT_ROOT=/var/lib/aida/artifacts
```

For S3 or an S3-compatible service such as MinIO, use the standard boto3
credential chain (instance role, environment, or shared config):

```bash
export SECURITY_SERVICE_ARTIFACT_BACKEND=s3
export SECURITY_SERVICE_S3_BUCKET=aida-artifacts
export SECURITY_SERVICE_S3_PREFIX=service
export SECURITY_SERVICE_S3_REGION=us-east-1
# export SECURITY_SERVICE_S3_ENDPOINT_URL=http://minio:9000
```

Downloads re-check the stored digest before returning bytes, so locally tampered
files are rejected. The filesystem backend resolves every key under
`ARTIFACT_ROOT` and refuses path traversal. The scan path never deletes blobs;
retention is an explicit operator action.

## Artifact retention

Artifacts are deliberately not expired automatically: deleting a blob removes the
stored SARIF or SBOM that evidence points at, so choose a window that matches
your evidence-retention policy. Prune explicitly with the admin CLI, optionally
limited to one tenant and previewed first:

```bash
# Show how many artifacts and bytes would be removed
uv run security-admin prune-artifacts --retention-days 30 --dry-run

# Delete artifacts created more than 30 days ago
uv run security-admin prune-artifacts --retention-days 30

# Limit one tenant and tune the deletion batch
uv run security-admin prune-artifacts \
  --retention-days 30 --tenant acme --batch-size 200
```

The cutoff is based on `Artifact.created_at`. Each batch deletes the stored blob
first and then its database row, committing between batches so a long run does
not hold one large transaction. If a blob deletion fails, the row is retained
and retried on the next run. In S3-compatible stores, enable bucket versioning
and lifecycle rules only after deciding how long deleted objects must remain
recoverable.

For scheduled dev/staging operation, run history, metrics, the default dry-run
mode, and live-deletion preconditions, see the opt-in retention component in
[`phase6-operations.md`](phase6-operations.md#artifact-retention-component).
The component is absent from every overlay by default; production relies on
provider-managed storage lifecycle/retention.

## Repository sources and worker isolation

A repository is registered with exactly one source:

- `source_path` points at an existing checkout under `SCAN_ROOT` (development
  and CI fixtures);
- `clone_url` tells the worker to clone the repository for each job.

Clone URLs must use `https://`, `ssh://`, or scp-like `git@host:path` syntax.
Embedded credentials, queries, fragments, and option-like values are rejected.
Enable `ALLOW_INSECURE_GIT=true` only for trusted plain-HTTP servers, and
`ALLOW_LOCAL_GIT=true` only for local development.

The worker checks out the queued commit below
`WORKSPACE_ROOT/<tenant>/<job>/repo`, verifies `HEAD`, scans it, and removes the
checkout afterwards. Read-only git objects are handled during cleanup on
Windows. A failed clone is cleaned up before the job is retried.

`SANDBOX_BACKEND=process` runs the scanner in a worker thread. Use
`SANDBOX_BACKEND=docker` for untrusted repositories. The Docker backend runs the
scanner image with:

- no network (`--network none`);
- a read-only workspace mount;
- a read-only container filesystem and a small `noexec` `/tmp`;
- `--cap-drop ALL`, `no-new-privileges`, and a numeric non-root user;
- memory, CPU, and PID limits;
- a wall-clock timeout and bounded output.

The worker validates the container JSON and re-derives the decision from
findings before writing evidence. Stderr is deliberately discarded because it
can contain source snippets or paths. The scanner image must already be present
on the worker (`--pull never`). Build a local image with:

```bash
docker build -f docker/scanner.Dockerfile -t aida-scanner:local .
```

Pin the image by digest and add SBOM/provenance steps in Phase 5.

## Model metadata and drift

Layer 4 metadata can reach the service in two ways:

1. **Pipeline-declared.** A build pipeline that already ran an LLM reports the
   model on scan submission:

   ```json
   {
     "commit_sha": "0123456789abcdef...",
     "model": {
       "name": "deepseek-r1:14b",
       "digest": "sha256:…",
       "policy_version": "prompt-policy/2026-01",
       "provider": "ollama",
       "family": "qwen2",
       "parameter_size": "14B",
       "quantization": "Q4_K_M"
     }
   }
   ```

   Digests may be sent as bare 64-character hex or `sha256:<hex>`; both are
   normalized. `model.name=not-invoked` must not carry a digest.

2. **Worker-side Layer 4.** Set `LLM_ENABLED=true` and point `LLM_BASE_URL` at a
   trusted Ollama server. After the deterministic/semantic/operational scan, the
   worker resolves the configured model from Ollama's `/api/tags`, runs the
   existing AI Auditor over the checkout, and records aggregate counts. The
   model layer runs outside the Docker sandbox, so it works with either sandbox
   backend; only source text is sent to Ollama, never executed.

Evidence records the model name, SHA-256 digest, policy version, provider,
family, parameter size, quantization, and an `ai` summary with source, status,
file/attempt/response counts, and the maximum confidence. Prompts, completions,
and source code are never stored in evidence, logs, or spans.

Model drift is `true` when more than one invoked `(name, digest,
policy_version)` tuple appears in tenant evidence. Changing the prompt policy
therefore counts as drift even when the model weights are unchanged. If Ollama
is unavailable the scan still succeeds; the model is recorded as `not-invoked`
with `ai.status=unavailable`. `LLM_MAX_FILES` caps the number of files analyzed,
and skipped files are counted in `ai.skipped_files`.

## Configuration

All variables use the `SECURITY_SERVICE_` prefix.

| Variable | Default | Notes |
|----------|---------|-------|
| `DATABASE_URL` | required | `postgresql+asyncpg://…`; plain `postgresql://` and `postgres://` are normalized |
| `JWT_SECRET` | — | HS256 shared secret, at least 32 characters. Exactly one of `JWT_SECRET`/`JWKS_URL` is required |
| `JWKS_URL` | — | OIDC JWKS endpoint (http/https). Defaults to RS256 |
| `JWT_ISSUER` | — | Optional `iss` check |
| `JWT_AUDIENCE` | — | Optional `aud` check |
| `JWT_ALGORITHMS` | inferred | Comma-separated allowlist; defaults to `HS256` for a shared secret, `RS256` for JWKS |
| `SCAN_ROOT` | `.` | Every repository path must resolve inside this directory |
| `AUTO_CREATE_SCHEMA` | `false` | Applies pending Alembic migrations on API startup. Prefer `security-admin migrate` before deployment |
| `SESSION_COOKIE_NAME` | `security_session` | Browser session cookie name |
| `SESSION_COOKIE_SECURE` | `true` | Set `false` only for local HTTP |
| `FRONTEND_DIST` | `frontend/dist` | Built SPA bundle directory served under `/app/`; `/app/frontend/dist` in the container image |
| `DEV_LOGIN` | `false` | Enables local token-to-session exchange at `POST /api/v1/auth/session`; keep false outside local development |
| `OIDC_ISSUER` | — | OIDC issuer URL; set together with `OIDC_CLIENT_ID` to enable browser OIDC sign-in |
| `OIDC_CLIENT_ID` | — | OIDC client ID; required with `OIDC_ISSUER` |
| `OIDC_CLIENT_SECRET` | — | Optional OIDC client secret (at least 8 characters when set); inject from secret management |
| `OIDC_REDIRECT_URL` | request origin + `/api/v1/auth/oidc/callback` | OIDC callback URL registered with the provider |
| `OIDC_SCOPES` | `openid profile email` | Space-separated scopes; must include `openid` |
| `OIDC_COOKIE_SECRET` | — | Optional at least 32-character key for OIDC transaction cookies when `JWT_SECRET` is not set |
| `WORKER_POLL_SECONDS` | `2.0` | Idle poll interval |
| `WORKER_VISIBILITY_TIMEOUT_SECONDS` | `300` | A `running` lock older than this is recovered |
| `WORKER_MAX_ATTEMPTS` | `3` | Attempts before a job is marked `failed` |
| `RATE_LIMIT_ENABLED` | `true` | Enables the in-process API rate limiter |
| `RATE_LIMIT_REQUESTS` | `300` | Requests per credential (or host when unauthenticated) per window |
| `RATE_LIMIT_WINDOW_SECONDS` | `60` | Sliding window length in seconds |
| `RATE_LIMIT_HOST_MULTIPLIER` | `10` | Host-wide cap as a multiple of `RATE_LIMIT_REQUESTS` |
| `MAX_SOURCE_FILE_BYTES` | `1000000` | Files larger than this are skipped by the scanner wrapper |
| `OTEL_ENABLED` | `false` | Installs the OpenTelemetry tracer provider |
| `OTEL_SERVICE_NAME` | `ai-devsecops-service` | `service.name` resource attribute |
| `OTEL_EXPORTER_ENDPOINT` | — | OTLP/HTTP traces endpoint; spans are dropped when unset |
| `METRICS_ENABLED` | `false` | Exposes `/metrics` on the API and starts the worker metrics server |
| `METRICS_TOKEN` | — | Optional scrape bearer token, at least 16 characters |
| `WORKER_METRICS_ADDRESS` | `127.0.0.1` | Worker metrics bind address; keep it on a private interface |
| `WORKER_METRICS_PORT` | `9101` | Worker metrics port; use a distinct port per worker on one host |
| `ARTIFACT_BACKEND` | `filesystem` | `filesystem` or `s3` |
| `ARTIFACT_ROOT` | `artifacts` | Filesystem backend root; created on startup |
| `S3_BUCKET` | — | Required when `ARTIFACT_BACKEND=s3` |
| `S3_PREFIX` | empty | Optional key prefix inside the bucket |
| `S3_ENDPOINT_URL` | AWS default | Set for MinIO and other S3-compatible services |
| `S3_REGION` | boto3 default | Bucket region |
| `MAX_ARTIFACT_BYTES` | `25000000` | Maximum SBOM upload size |
| `WORKSPACE_ROOT` | `workspaces` | Parent directory for per-job clones; cleaned after each job |
| `ALLOW_LOCAL_GIT` | `false` | Allow `file://` and absolute-path clones (development only) |
| `ALLOW_INSECURE_GIT` | `false` | Allow plain `http://` and `git://` clone URLs |
| `GIT_TIMEOUT_SECONDS` | `120` | Clone and checkout timeout |
| `SANDBOX_BACKEND` | `process` | `process` for trusted checkouts or `docker` for isolation |
| `SANDBOX_IMAGE` | — | Required for Docker; pin by digest |
| `SANDBOX_TIMEOUT_SECONDS` | `300` | Container scan timeout |
| `SANDBOX_MEMORY_MB` | `512` | Container memory limit |
| `SANDBOX_CPUS` | `1.0` | Container CPU limit |
| `SANDBOX_MAX_OUTPUT_BYTES` | `50000000` | Reject larger container output |
| `LLM_ENABLED` | `false` | Run Layer 4 in the worker against Ollama |
| `LLM_MODEL` | `deepseek-r1:14b` | Ollama model name; must exist in `/api/tags` |
| `LLM_BASE_URL` | `http://127.0.0.1:11434` | Trusted Ollama base URL |
| `LLM_TIMEOUT_SECONDS` | `60` | Per-request model timeout |
| `LLM_MAX_FILES` | `25` | Maximum files sent to Layer 4 per scan |
| `LLM_POLICY_VERSION` | — | Optional prompt/policy label stored in evidence |

`SCAN_ROOT` is a hard boundary: repository creation and worker execution both
reject paths that escape it, including symlink-resolved paths.

## Authentication and RBAC

Tokens must be JWTs with `exp` and `sub`. Send them as
`Authorization: Bearer <token>`.

- **HS256**: configure `JWT_SECRET`.
- **OIDC / RS256**: configure `JWKS_URL`; the signing key is selected by `kid`.
  Set `JWT_ISSUER` and `JWT_AUDIENCE` when the issuer is shared.

Tokens are accepted only while their `exp` is in the future. When the issuer
includes a `jti`, the service also rejects tokens whose identifier was revoked
before expiry. Tokens without `jti` cannot be revoked individually.

Authorization is tenant-scoped. The tenant is part of the URL, and the caller
must have a `Membership` row in that tenant. Non-members receive `404` so tenant
existence is not disclosed. Cross-tenant object IDs are filtered by tenant in
every query.

| Permission | developer | reviewer | security engineer | administrator |
|------------|:---------:|:--------:|:-----------------:|:-------------:|
| `scan:create` | ✓ | ✓ | ✓ | ✓ |
| `scan:read` | ✓ | ✓ | ✓ | ✓ |
| `finding:read` | ✓ | ✓ | ✓ | ✓ |
| `finding:update` | — | ✓ | ✓ | ✓ |
| `override:read` | ✓ | ✓ | ✓ | ✓ |
| `override:manage` | — | ✓ | ✓ | ✓ |
| `policy_report:read` | ✓ | ✓ | ✓ | ✓ |
| `policy_report:write` | — | — | ✓ | ✓ |
| `receipt:read` | ✓ | ✓ | ✓ | ✓ |
| `repository:manage` | — | — | ✓ | ✓ |
| `dashboard:read` | ✓ | ✓ | ✓ | ✓ |
| `member:manage` | — | — | — | ✓ |

`member:manage` allows administrators to list, add, update, and remove tenant
members through the HTTP API or the dashboard. The service rejects any change
that would remove or demote the last administrator with `409`, so a tenant can
never lock itself out. The admin CLI (`add-member`) remains available for
bootstrap and break-glass operations.

### Browser sign-in, SPA, and sessions

The built React/TypeScript SPA is served same-origin at `/app/`; `/app` redirects
to `/app/`, unknown extensionless paths fall back to `index.html`, hashed assets
are cached immutably, and `index.html` is `no-store`. API, docs, metrics, health,
and the legacy `/dashboard/{tenant}` routes are not intercepted. If the bundle
is absent, `/app/` returns `503` with `{"detail":"Frontend bundle is not built"}`.

Browser authentication uses an `HttpOnly`, `SameSite=Lax` session cookie with
path `/` (`Secure` controlled by `SESSION_COOKIE_SECURE`). There are two ways to
obtain it:

- **Local development exchange:** when `DEV_LOGIN=true`,
  `POST /api/v1/auth/session` accepts a signed token and sets the session
  cookie. It returns `404` when local sign-in is disabled.
- **OIDC Authorization Code + PKCE:** when `OIDC_ISSUER` and `OIDC_CLIENT_ID`
  are set, `/api/v1/auth/oidc/login` starts Authorization Code + PKCE with a
  short-lived signed transaction cookie, state, and nonce; the callback
  exchanges the code server-side, verifies the ID token, sets the session
  cookie, and redirects to `/app/`. Provider tokens and client secrets never
  reach browser JavaScript, URLs, logs, or API errors. Failures redirect to
  `/app/sign-in?error=<allowlisted-code>` with `Cache-Control: no-store`.

The session cookie and bearer tokens are both accepted on JSON API routes.
Cookie-authenticated mutating requests must send `X-CSRF-Token` matching the
double-submit CSRF cookie; missing or mismatched values return `403`. Bearer
API clients are CSRF-exempt. `GET /api/v1/auth/csrf` returns the token in JSON
and sets the `HttpOnly` CSRF cookie at path `/` (with `Cache-Control: no-store`).
Legacy dashboard member forms continue to use a hidden form field with the same
double-submit cookie. `POST /api/v1/auth/session` remains exempt from the CSRF
header and clears any stale CSRF cookie when the session is replaced.

`GET /api/v1/auth/config` reports which sign-in methods are enabled without
returning secrets, and `GET /api/v1/me/tenants` lists the caller's tenant
memberships and roles. `POST /api/v1/auth/logout` revokes the token when
possible and clears the session and CSRF cookies; cookie-authenticated logout
requires the CSRF header, while bearer logout does not.

```bash
curl -s -X POST http://127.0.0.1:8080/api/v1/auth/session \
  -H 'content-type: application/json' \
  -d '{"token":"<jwt>"}'
```

### Audit trail

Security-relevant mutations are appended to the `audit_events` table (Alembic
revision `a8e1c0d44b17`): sign-in/sign-out, member and role changes, finding
triage, and override create/revoke. Detail maps are sanitized to small scalar
values and omit credential-like keys (`token`, `secret`, `password`,
`authorization`, `cookie`, `verifier`, `code`). Tenant members with
`dashboard:read` can query `GET /api/v1/tenants/{tenant}/audit` with pagination
and an optional `action` filter; results include tenant events plus `auth.*`
events for current tenant members.

### Token revocation and logout

`POST /api/v1/auth/revoke` revokes the bearer token used for the request and
clears the dashboard cookie. It returns `204` on success, or `400` when the
token has no `jti` claim. `POST /api/v1/auth/logout` is the dashboard
counterpart: it accepts the session cookie, revokes the token when possible,
and always clears the cookie.

Revoked identifiers are stored in PostgreSQL until the token's natural expiry,
and every authenticated request checks them. Expired revocation rows are
deleted opportunistically on each revoke, so the table does not grow without
bound. Revocation is per token; it does not disable the subject's other
sessions or credentials.

## Rate limiting

The API applies an in-process sliding-window limiter to every route except
`/healthz`, `/readyz`, and `/metrics`. Two buckets are checked:

- a **host bucket** capped at
  `RATE_LIMIT_REQUESTS × RATE_LIMIT_HOST_MULTIPLIER` requests per
  `RATE_LIMIT_WINDOW_SECONDS`;
- an **identity bucket** capped at `RATE_LIMIT_REQUESTS`, keyed by the bearer
  token or dashboard cookie hash plus the client host.

Credentials are hashed before they become limiter keys, so tokens are never
retained in memory or logs. Rejections return `429` with a `Retry-After`
header and increment `security_http_rate_limited_total`.

Counters are local to each API process. Deployments with multiple replicas
should also apply a shared limit at the ingress or service mesh. Staging and
production Ingresses set ingress-nginx edge rate limits that complement, not
replace, this per-process limiter; the limits are enforced per controller
instance/client IP, so multi-replica ingress controllers need a shared edge
limit. Replica sizing and pre-scaling checks are in
[`phase6-operations.md`](phase6-operations.md#api-scale-edge-protection). The
limiter bounds its key table and drops stale keys, so token churn cannot grow
memory without limit.

## API surface

| Method | Path | Permission |
|--------|------|------------|
| `GET` | `/healthz`, `/readyz` | none |
| `GET` | `/app/` | none (static SPA; `503` when not built) |
| `GET` | `/api/v1/auth/config` | none (sign-in method flags, no secrets) |
| `POST` | `/api/v1/auth/session` | valid token, only when `DEV_LOGIN=true` |
| `GET` | `/api/v1/auth/oidc/login` | none, only when OIDC is configured |
| `GET` | `/api/v1/auth/oidc/callback` | none (state/nonce protected) |
| `GET` | `/api/v1/auth/csrf` | session cookie or valid token |
| `POST` | `/api/v1/auth/revoke` | valid token (cookie mutation requires CSRF) |
| `POST` | `/api/v1/auth/logout` | session cookie + CSRF or valid token |
| `GET` | `/api/v1/me` | valid token or session cookie |
| `GET` | `/api/v1/me/tenants` | valid token or session cookie |
| `GET` | `/api/v1/tenants/{tenant}/audit` | `dashboard:read` |
| `GET` | `/api/v1/tenants/{tenant}/repositories` | `scan:read` |
| `POST` | `/api/v1/tenants/{tenant}/repositories` | `repository:manage` |
| `GET` / `POST` | `/api/v1/tenants/{tenant}/members` | `member:manage` |
| `PATCH` / `DELETE` | `/api/v1/tenants/{tenant}/members/{member_id}` | `member:manage` |
| `POST` | `/api/v1/tenants/{tenant}/repositories/{repo}/scans` | `scan:create` |
| `GET` | `/api/v1/tenants/{tenant}/scans` | `scan:read` |
| `GET` | `/api/v1/tenants/{tenant}/scans/{job_id}` | `scan:read` |
| `POST` | `/api/v1/tenants/{tenant}/scans/{job_id}/cancel` | `scan:create` |
| `GET` | `/api/v1/tenants/{tenant}/findings` | `finding:read` |
| `PATCH` | `/api/v1/tenants/{tenant}/findings/{finding_id}` | `finding:update` |
| `GET` / `POST` | `/api/v1/tenants/{tenant}/overrides` | `override:read` / `override:manage` |
| `POST` | `/api/v1/tenants/{tenant}/overrides/{id}/revoke` | `override:manage` |
| `GET` | `/api/v1/tenants/{tenant}/receipts/{job_id}` | `receipt:read` |
| `GET` | `/api/v1/tenants/{tenant}/receipts/{job_id}/verify` | `receipt:read` |
| `POST` | `/api/v1/tenants/{tenant}/policy-reports/ingest` | `policy_report:write` |
| `GET` | `/api/v1/tenants/{tenant}/policy-reports` | `policy_report:read` |
| `GET` | `/api/v1/tenants/{tenant}/policy-reports/{report_id}` | `policy_report:read` |
| `GET` | `/api/v1/tenants/{tenant}/scans/{job_id}/artifacts` | `receipt:read` |
| `POST` | `/api/v1/tenants/{tenant}/scans/{job_id}/artifacts?kind=sbom` | `scan:create` |
| `GET` | `/api/v1/tenants/{tenant}/artifacts/{artifact_id}` | `receipt:read` |
| `GET` | `/api/v1/tenants/{tenant}/dashboard` | `dashboard:read` |
| `GET` | `/dashboard/{tenant}` | `dashboard:read` (cookie or bearer) |

OpenAPI is served at `/docs` and `/openapi.json`. Repository creation accepts
exactly one of `source_path` or `clone_url`. Scan submission accepts an optional
`model` object as described in [Model metadata and drift](#model-metadata-and-drift).

### Pagination

Every collection endpoint — repositories, members, scans, findings,
overrides, policy reports, and a scan's artifacts — accepts `limit` (1–200,
default `50`) and `offset` (default `0`) and returns the same envelope:

```json
{
  "items": [],
  "total": 0,
  "limit": 50,
  "offset": 0,
  "has_more": false
}
```

`total` is the filtered row count before paging, and
`has_more` is `offset + len(items) < total`. Out-of-range `limit` or negative
`offset` values return `422`. Filters such as repository, severity, status, and
kind are applied before the count, so `total` always matches the filtered set.

### Idempotent scan submission

`POST …/scans` accepts an optional `Idempotency-Key` header. If omitted, the key
defaults to `{repository}:{commit_sha}`, plus `:model:<fingerprint>` when a
`model` object is supplied. The unique `(tenant_id, idempotency_key)` constraint
makes duplicate submissions return the existing job with `200` instead of
creating another scan; a newly created job returns `201`. Re-scanning one commit
with two different models therefore creates two jobs unless the caller supplies
the same explicit key.

## Queue and worker semantics

- Jobs are rows in `scan_jobs` with status `queued`, `running`, `succeeded`,
  `failed`, or `cancelled`.
- Claims use `SELECT … FOR UPDATE SKIP LOCKED` on PostgreSQL, so concurrent
  workers never take the same row. SQLite serializes writers and omits the lock
  clause.
- A claim increments `attempts` and records `locked_by` / `locked_at`.
- Failed attempts are requeued with bounded exponential backoff
  (`min(2**attempts, 60)` seconds) until `max_attempts`, then marked `failed`.
- Every worker iteration first recovers `running` jobs whose lock is older than
  the visibility timeout. Exhausted jobs become `failed` with an error message.
  `cancelled` jobs are never requeued or recovered.
- `POST …/scans/{job_id}/cancel` cancels a `queued` job immediately. For a
  `running` job it records `cancel_requested`, and the worker stops at its next
  checkpoint. Jobs that are already terminal return `409`.
- Workers check cancellation before scanning, after the scanner returns, and
  immediately before committing the result. A cancellation observed at the last
  checkpoint rolls the transaction back, so no partial findings, evidence, or
  artifact rows survive. A SARIF blob written by the cancelled attempt is
  removed unless a retained artifact row from an earlier attempt already
  references the same key.
- A job that already has evidence is treated as succeeded, so redelivery after a
  partial failure cannot create a second evidence row. Findings from the current
  attempt are replaced within the same transaction.
- Scanning uses the configured sandbox: an in-process thread for trusted
  checkouts or a locked-down container for untrusted repositories.
- Cloned checkouts are job-scoped temporary directories and are removed after
  the attempt, including failed clones.

## Service evidence

Stored evidence uses schema `scan-evidence/1.0` and is intentionally distinct
from the signed release receipt in `docs/security-receipts.md`.

It records:

- tenant, repository slug, commit SHA, and scan job ID;
- a source-tree digest and the serialized scanner findings;
- the SARIF document digest and the finding snapshot digest;
- artifact descriptors for the stored SARIF/SBOM blobs (kind, media type,
  digest, size), with the SARIF descriptor required to match `sarif_digest`;
- the re-derived decision (`BLOCK` for unsuppressed HIGH/CRITICAL,
  `MANUAL_REVIEW` for other findings, `APPROVE` when none remain);
- the active override snapshot with owner, reason, ticket, and expiry;
- scanner version, model identity/digest/policy, and aggregate Layer 4 counts
  (`not-invoked` when Layer 4 is off);
- a canonical `receipt_digest` over the payload.

`GET …/receipts/{job_id}/verify` re-checks the digest, the derived decision, the
override expiry rules, and — when findings are available — that the evidence
snapshot matches the findings stored in PostgreSQL. A modified decision fails
even if an attacker recomputes `receipt_digest`, because the decision is derived
from findings rather than trusted.

## Dashboard

`GET /dashboard/{tenant}` renders:

- risk by repository (active, blocking, suppressed, latest commit/decision);
- unsuppressed HIGH/CRITICAL findings with commit, receipt ID, and remediation state;
- model usage and drift across recorded evidence, including policy versions;
- overrides expiring within seven days;
- evidence verification counts and LLM invocation counts;
- forwarded Kyverno PolicyReport counts, per-namespace summaries, and up to 20
  open policy violations (raw reports remain the historical evidence);
- for administrators, the tenant member list with add, role-change, and remove
  forms.

PolicyReports are ingested by `scripts/forward_policy_reports.py`, which
sanitizes and batches Kyverno report JSON before POSTing it to the tenant-scoped
ingest endpoint. See
[`phase5-kubernetes.md`](phase5-kubernetes.md#policyreport-forwarding-to-the-dashboard)
for the forwarder workflow. The scheduled in-cluster CronJob, its tenant-scoped
credential bootstrap/rotation flow, and operational troubleshooting are
documented in [`phase6-operations.md`](phase6-operations.md).

The JSON equivalent is `GET /api/v1/tenants/{tenant}/dashboard`. Risk reflects
the latest scan per repository; older scans remain available as history through
the scans and findings endpoints.

## OpenTelemetry redaction

Telemetry is opt-in. When enabled, spans may carry identifiers, counts,
durations, and decisions. FastAPI requests are instrumented, and worker
`scan.process` spans carry job ID, worker ID, attempt number, and error type
only. `sanitize_attributes` drops any attribute whose name contains markers such
as `authorization`, `code`, `content`, `cookie`, `credential`, `diff`,
`password`, `prompt`, `response`, `secret`, `source`, or `token`. Only scalar
values are kept and strings are truncated to 128 characters.

Never add source snippets, diffs, prompts, model responses, tokens, or
credentials to span attributes. The sanitizer is a safety net, not permission to
log sensitive data.

## Prometheus metrics and observability stack

`METRICS_ENABLED=true` exposes `GET /metrics` on the API. If `METRICS_TOKEN` is
set, scrapers must send `Authorization: Bearer <token>`; otherwise the endpoint
is unauthenticated, so bind the API to an internal interface. The endpoint
returns the Prometheus text format and refreshes database-backed gauges from
PostgreSQL on every scrape. If the database is unreachable, process metrics are
still returned and `security_metrics_scrape_errors_total` increments.

The worker exposes its own registry on `WORKER_METRICS_ADDRESS:WORKER_METRICS_PORT`
when metrics are enabled. Give every worker on a host a unique port.

| Metric | Type | Labels | Meaning |
|--------|------|--------|---------|
| `security_scan_submissions_total` | counter | `tenant`, `result` | API submissions, split into `created` and `duplicate` |
| `security_scan_attempts_total` | counter | `outcome` | Worker attempts: `succeeded`, `retry`, `failed`, or `cancelled` |
| `security_scan_cancellations_total` | counter | `tenant`, `result` | Cancel requests: `immediate`, `requested`, or `rejected` |
| `security_scan_completions_total` | counter | `decision` | Completed scans by derived decision |
| `security_scan_duration_seconds` | histogram | — | Worker processing time per claimed job |
| `security_scan_findings_total` | counter | `severity` | Findings recorded by completed scans |
| `security_evidence_verifications_total` | counter | `source`, `valid` | API and worker evidence checks |
| `security_artifacts_stored_total` | counter | `kind`, `backend` | SARIF/SBOM artifacts written |
| `security_artifact_bytes_total` | counter | `kind`, `backend` | Artifact bytes written |
| `security_artifact_digest_mismatches_total` | counter | — | Downloads that failed digest verification |
| `security_scan_queue_jobs` | gauge | `status` | Jobs by current DB status, refreshed on scrape |
| `security_scan_queue_oldest_seconds` | gauge | — | Age of the oldest queued job |
| `security_stale_jobs_recovered_total` | counter | — | Expired worker locks recovered |
| `security_http_requests_total` | counter | `method`, `route`, `status` | API requests by normalized route |
| `security_http_request_duration_seconds` | histogram | `method`, `route` | API request duration |
| `security_http_rate_limited_total` | counter | — | API requests rejected with `429` |

Routes use the FastAPI template (`/api/v1/tenants/{tenant}/...`), not raw URLs,
so tenant and repository identifiers do not explode label cardinality. Labels
never include code, prompts, completions, credentials, tokens, file contents,
or query strings.

A local stack is provided under `docker/observability`:

```bash
docker compose -f docker/observability/compose.yaml up -d
```

It starts Prometheus (`http://127.0.0.1:9090`), Grafana
(`http://127.0.0.1:3000`, default `admin` / `change-me`), Jaeger
(`http://127.0.0.1:16686`), and an OpenTelemetry collector on ports `4317`
(gRPC) and `4318` (HTTP). The bundled dashboard covers queue depth, oldest
queued age, throughput, scan latency, findings by severity, evidence failures,
HTTP latency/5xx rate, artifact bytes, and stale locks.

Point the API at the collector to ship spans:

```bash
export SECURITY_SERVICE_OTEL_ENABLED=true
export SECURITY_SERVICE_OTEL_EXPORTER_ENDPOINT=http://127.0.0.1:4318/v1/traces
export SECURITY_SERVICE_METRICS_ENABLED=true
export SECURITY_SERVICE_METRICS_TOKEN="$(openssl rand -hex 24)"
```

Prometheus scrapes `host.docker.internal:8080` and `host.docker.internal:9101`
by default. If you set `METRICS_TOKEN`, add the same bearer credentials to
`docker/observability/prometheus.yml`. In production, terminate TLS in front of
Grafana, keep the worker metrics port on a private network, and back up the
`prometheus-data` volume.

## Tests

```bash
# Offline (SQLite)
uv run pytest tests/service -v

# PostgreSQL (matches CI)
docker run -d --name aida-test-pg \
  -e POSTGRES_USER=aida -e POSTGRES_PASSWORD=aida-test -e POSTGRES_DB=aida \
  -p 55432:5432 postgres:16-alpine
export SECURITY_SERVICE_TEST_DATABASE_URL=postgresql+asyncpg://aida:aida-test@127.0.0.1:55432/aida
uv run pytest tests/service -v
```

The suite covers tenant isolation, RBAC boundaries, path confinement, the full
queued-scan path, idempotent redelivery, stale-lock recovery, retry exhaustion,
override lifecycle and expiry, dashboard aggregation, model metadata and drift,
member management and last-administrator protection, dashboard CSRF, evidence
tampering, artifact storage/download, SBOM upload, digest verification,
repository cloning, workspace cleanup, Prometheus metrics and queue gauges,
Docker command hardening, telemetry redaction, rate limiting, token revocation,
scan cancellation, offset pagination, and operator-driven artifact retention.

CI runs the same tests in a dedicated `service` job with a PostgreSQL 16 service
container.

## Phase 4 limitations

- Migrations are applied with `security-admin migrate` (or `init-db`); there is
  no automatic rollback in production. Take a database backup before upgrading.
- The dashboard cookie carries the original JWT. Tokens with a `jti` can be
  revoked individually with `/auth/revoke` or `/auth/logout`; tokens without a
  `jti` remain valid until expiry, and revocation does not disable the subject's
  other sessions.
- Rate limit counters are per API process. Multiple replicas need a shared edge
  limit in addition to the built-in limiter; the ingress-nginx annotations are
  per controller instance/client IP and do not create a global quota or add
  Redis/stateful infrastructure. Staging/production edge limits, replica
  guidance, and `/metrics` auth requirements are documented in
  [`phase6-operations.md`](phase6-operations.md#api-scale-edge-protection).
- The `process` sandbox is not a security boundary. Use `SANDBOX_BACKEND=docker`
  with a pinned scanner image for untrusted repositories. Submodules are not
  fetched.
- The scanner image and its SBOM/provenance are built in Phase 5; the worker
  never pulls an image implicitly.
- Artifact retention from the CLI is manual and operator-driven; an opt-in
  dev/staging CronJob component defaults to dry-run and requires a verified
  backup, restore drill, and explicit live-mode approval before deleting. With
  no component enabled there is no scheduled lifecycle policy, and pruning
  permanently deletes both the blob and its artifact row. Back up
  `ARTIFACT_ROOT` or the S3 bucket together with PostgreSQL before pruning and
  see
  [`phase6-operations.md`](phase6-operations.md#artifact-retention-component).
- `/metrics` is unauthenticated unless `METRICS_TOKEN` is set. In the shipped
  Kubernetes configuration the API `/metrics` endpoint requires the bearer
  `SECURITY_SERVICE_METRICS_TOKEN` from `aida-service-secrets`, mounted as a
  read-only Prometheus `credentials_file` (never inline); worker metrics are
  unauthenticated by design and stay private via `aida-worker-ingress`
  (`monitoring` namespace only, no Ingress/NodePort/TLS). Keep both on
  cluster-internal Service DNS and follow the token/scaling guidance in
  [`phase6-operations.md`](phase6-operations.md#api-scale-edge-protection).
- Prometheus and Grafana are provided as a local stack, not a managed
  production monitoring service. Prometheus-compatible alert rules, `promtool`
  tests, minimal scrape examples, operator-tunable starting SLI thresholds, and
  per-alert runbooks ship in `deploy/observability/` and
  [`phase6-operations.md`](phase6-operations.md#alert-runbooks); wiring the
  cluster's Prometheus/Alertmanager receiver, long-term storage, and backup
  automation remains deployment-specific.
- Pipeline-declared model metadata is an attestation: the service validates its
  shape but cannot independently prove which model ran outside the worker. Use
  `LLM_ENABLED=true` when the service must invoke and observe the model itself.
- Drift only covers evidence recorded by this tenant; it is not a global model
  registry.
- Service evidence is a queryable operational proof, not a signature. Release
  receipts plus GitHub attestations remain the portable release proof.
