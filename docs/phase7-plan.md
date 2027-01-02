# Phase 7: Product adoption and developer workflow

Phase 7 follows the completed Phase 6 repository work. Phase 4 built the shared
service, Phase 5 built the signed deployment, and Phase 6 proved day-2
operations on disposable clusters. Phase 7 turns that platform into a product
that developers and security teams can use every day.

Real cloud production launch remains **deferred and operator-owned**: DNS/TLS,
managed PostgreSQL/S3, `ClusterSecretStore`, provider backups/PITR, restore
drills, and production monitoring are not Phase 7 deliverables. Production and
`aida-policies-enforce` stay manual-sync and must not be described as deployed.

## Goals

- Replace the read-only server-rendered dashboard with a secure, fast,
  React + TypeScript SPA for scan submission, triage, overrides, evidence, and
  policy review.
- Add browser sign-in (OIDC Authorization Code + PKCE) without exposing tokens
  to JavaScript storage.
- Bind pull-request events from GitHub to queued scans and repository check
  results.
- Make PR decisions diff-aware so pre-existing findings do not block unrelated
  changes while newly introduced blocking findings do.
- Expand detection to infrastructure-as-code and dependency manifests without
  weakening deterministic gating.
- Make multi-replica API behavior predictable under shared quotas and load.

## Locked architecture decisions

| Decision | Choice | Reason |
|---|---|---|
| Frontend | React + TypeScript + Vite SPA under `frontend/` | Typed, component-based UI without rewriting the Python service |
| Production delivery | Static Vite build served same-origin by FastAPI under `/app/` | One image, one deployment, no Node runtime, no CORS |
| Node.js role | Build and development tooling only | Node runs in CI and the Docker build stage, never as a cluster service |
| Routing and data | React Router + TanStack Query + typed API client | Predictable server-state caching, retries, and auth error handling |
| Styling | Tailwind CSS built locally; no CDN assets or remote fonts | Self-contained CSP-friendly assets |
| Browser authentication | Same-origin `HttpOnly`, `Secure`, `SameSite=Lax` session cookie | No tokens in `localStorage`, `sessionStorage`, URLs, or logs |
| CSRF | Double-submit `X-CSRF-Token` header for cookie-authenticated mutations | Bearer API clients stay unchanged; browser writes stay protected |
| OIDC | Backend Authorization Code + PKCE with state and nonce | Provider tokens never reach browser JavaScript |
| API | FastAPI remains the source of truth | Scanner, queue, RBAC, evidence, and Phase 6 operations stay intact |
| Supply chain | Digest-pinned Node build image, committed lockfile, `npm ci`, Trivy/SBOM coverage | Reproducible frontend builds and scanned dependencies |
| Compatibility | Legacy `/dashboard/{tenant}` remains until SPA parity | Safe incremental migration |

## Planned work items

### 1. Browser authentication and React/TypeScript SPA

**Status:** Implemented and locally verified. Slice 1 (sign-in, session/CSRF,
SPA delivery, tenant overview/audit, backend audit storage) was completed and
locally verified on 2026-12-29. The interactive SPA management screens and the
Evidence Docket redesign were implemented and locally verified on 2026-12-31.
The browser-driven Compose flow submitting a scan, observing `BLOCK`, verifying
evidence, and downloading SARIF through the SPA UI was implemented and locally
verified on 2027-01-02; see
[`phase7-acceptance.md`](phase7-acceptance.md) for evidence.

#### Work

- Scaffold `frontend/` with React, TypeScript strict mode, Vite, ESLint,
  Vitest, and React Testing Library. Pin the Node base image by digest in the
  Dockerfile and commit `package-lock.json`.
- Add a Node build stage to `docker/service.Dockerfile`:
  - copy `package*.json` first for layer caching;
  - run `npm ci && npm run build`;
  - copy only `frontend/dist` into the Python runtime image;
  - keep the runtime image free of Node and frontend sources.
- Serve the built SPA same-origin under `/app/`:
  - SPA fallback for client-side routes without intercepting `/api`, `/docs`,
    `/openapi.json`, `/metrics`, `/healthz`, `/readyz`, or `/dashboard`;
  - long-lived immutable caching for hashed assets, no-store for `index.html`;
  - compression and security headers including a restrictive CSP;
  - no secrets or runtime configuration embedded in the Vite bundle; use
    relative API URLs and server-provided state.
- Extend browser authentication:
  - accept the existing session cookie on JSON API routes in addition to
    Bearer tokens;
  - require a double-submit CSRF token on cookie-authenticated mutating
    requests and reject missing or mismatched values with `403`;
  - keep machine clients on Bearer tokens without CSRF requirements;
  - add backend OIDC login, callback, and logout routes using Authorization
    Code + PKCE, state, nonce, and server-side token exchange;
  - retain a local-development sign-in exchange for Compose and tests;
  - never store provider tokens in browser-accessible storage, URLs, HTML, or
    logs.
- Build the SPA screens:
  - sign-in and sign-out;
  - tenant overview using the existing dashboard data;
  - repositories list/onboarding;
  - scan submission, scan list, scan detail, and cancel;
  - findings list with filters, detail, and triage status/notes;
  - override request, approve/revoke if role permits, and expiry view;
  - receipt verification, artifact download, and evidence status;
  - Kyverno policy report and violation drill-down;
  - member role management;
  - permission-aware navigation and actions enforced again on the server.
- Record audit events for security-relevant mutations (member/role changes,
  override lifecycle, finding triage, and sign-in/sign-out) with an Alembic
  migration and read-only UI view.
- Add a `frontend` CI job: TypeScript check, ESLint, Vitest, production build,
  and dependency scanning. Keep existing Python/manifests gates green.

#### Acceptance criteria

- `npm ci`, `tsc --noEmit`, lint, frontend tests, and `npm run build` pass in
  CI; the existing `quality`, `service`, `custom-scan`, `supply-chain`,
  `container`, and `manifests` jobs stay green.
- A local Compose run of the built image signs in, submits a scan, observes
  `BLOCK`, verifies evidence, and downloads the SARIF artifact through the SPA.
- Cookie-authenticated mutations without a valid CSRF token return `403`;
  Bearer-authenticated API calls continue to work without a CSRF token.
- Mocked-OIDC tests cover valid login, invalid state/nonce, expired session,
  logout, and permission denial. No token or client secret appears in HTML,
  logs, URLs, or API error messages.
- Response checks confirm hashed assets are cacheable, `index.html` is not
  cached, CSP is present, and `/api`, `/docs`, `/metrics`, and health endpoints
  are unchanged.
- The deployment remains a single FastAPI workload and image; no Node runtime
  container is added.

### 2. GitHub pull-request integration

**Status:** Planned.

#### Work

- Add a GitHub App webhook endpoint that verifies the HMAC-SHA256 signature
  over the raw body, enforces a bounded timestamp/replay window, and deduplicates
  deliveries by delivery ID.
- Store repository-to-tenant mappings and integration policy (branch filters,
  blocking severity, enabled state) through an admin API and SPA settings page.
- On `pull_request` opened/synchronize/reopened, queue a scan for the head SHA
  and record the link between the check run and scan job.
- Publish GitHub Check Runs with concise summaries and finding annotations once
  the scan completes; support re-runs and cancellation of superseded runs.
- Use GitHub App credentials from environment/External Secrets, cache
  installation tokens in memory only, and support a configurable API base URL
  for GitHub Enterprise and mock-server tests.
- Keep webhook/App secrets out of Git, logs, metrics, and error responses.
  Update manifest validation and network egress/secret guidance where needed.

#### Acceptance criteria

- Signed fixtures cover valid events, invalid signatures, replayed deliveries,
  duplicate delivery IDs, and unsupported events; invalid requests fail closed.
- Duplicate delivery IDs produce one scan and one check workflow; a new head SHA
  creates a new scan and the previous active run is cancelled or marked stale.
- Check-run payloads contain stable rule IDs, severities, paths, and lines; no
  raw secrets, tokens, or source bodies are sent.
- All tests run against a mock GitHub API and pass offline.

### 3. Diff-aware scanning and baseline policy

**Status:** Planned.

#### Work

- Extend scan requests with an optional comparison base (`base_sha`) and mode;
  preserve full-repository scanning as the default.
- In the worker, compute changed files and classify findings as `introduced`,
  `pre_existing`, or `resolved` relative to the base revision or previous
  baseline; record the comparison inputs in evidence.
- Make blocking policy configurable: block on introduced findings by default for
  PR scans, while full scans keep existing behavior.
- Handle missing history, shallow clones, and unreachable base commits
  explicitly. Never silently treat an unknown baseline as clean.
- Expose comparison filtering in the API and SPA scan detail view.

#### Acceptance criteria

- A fixture repository with a pre-existing vulnerability and a new vulnerability
  reports only the introduced finding as blocking in PR mode and both in full
  mode.
- Re-running the same comparison is deterministic and idempotent.
- Missing/unreachable base behavior is tested and documented; baseline evidence
  is included in the receipt/verification data.
- Existing scan, evidence, and promotion-gate tests remain green.

### 4. Infrastructure-as-code and dependency detection coverage

**Status:** Planned.

#### Work

- Add deterministic checks for Dockerfiles, Kubernetes YAML, and Compose files
  with stable rule IDs, CWE references where applicable, SARIF mappings, and
  remediation text.
- Add an optional dependency/manifest adapter (for example OSV- or
  Trivy-compatible) that runs in a pinned sandbox image with bounded network
  access, produces SARIF/SBOM evidence, and degrades closed when the advisory
  source is unavailable.
- Extend the adversarial/benchmark corpus with benign and vulnerable fixtures
  for each new rule class and publish updated precision/recall results.
- Do not let the LLM approve high-risk code; new checks feed the same
  deterministic decision and evidence pipeline.

#### Acceptance criteria

- Every new rule has positive, negative, and remediation tests and appears in
  SARIF with stable identifiers.
- Offline fixtures prove dependency findings without external network access;
  sandboxed network runs are documented and pinned by digest.
- Benchmark results do not regress existing precision/recall thresholds, and
  the benchmark report is updated.

### 5. Multi-replica state and load readiness

**Status:** Planned.

#### Work

- Replace or supplement the per-process API rate-limit counter with a shared
  store (PostgreSQL-backed or an explicitly configured backend) so replicas
  enforce one quota; document failure behavior and fallback.
- Verify token revocation checks are shared across replicas and tested under
  concurrent requests.
- Add a reproducible load/soak script covering mixed scan submission,
  dashboard reads, polling, and cancellation.
- Document connection-pool sizing, worker scaling, graceful shutdown/drain, and
  resource guidance; add HPA recommendations without auto-sync changes.

#### Acceptance criteria

- With two API replicas behind a test entry point, a burst above the configured
  quota receives `429` consistently and normal traffic succeeds.
- Load/soak results record throughput, p95 latency, queue age, and error rate
  in `docs/phase7-acceptance.md` with the exact harness and environment.
- No jobs are lost or double-claimed during worker scale-in/out or API restart.

## Out of scope and deferred

- Real cloud production provisioning, paid managed PostgreSQL/S3, DNS/TLS
  issuance, provider restore drills, and production monitoring wiring.
- Automatic sync, automatic merge, or automatic promotion for
  `aida-production` or `aida-policies-enforce`.
- Rewriting the FastAPI backend in Node.js or introducing a Next.js SSR runtime.
- Full native mobile apps, real-time WebSocket dashboards, or a microservices
  split.
- Runtime workload protection agents such as Falco/eBPF and kernel-level
  sandbox isolation.
- Letting LLM output independently approve high-risk changes.

## Delivery and compatibility rules

- All database changes use Alembic migrations and are tested against PostgreSQL;
  SQLite remains supported for offline tests.
- Every mutating UI action is enforced server-side by RBAC and CSRF; hidden
  buttons are not an authorization boundary.
- No secrets, tokens, raw source bodies, or private metadata in frontend
  bundles, Git, logs, metrics, alerts, or error pages.
- New manifests and settings are covered by `scripts/validate_manifests.py`,
  existing pytest suites, and targeted tests for new behavior.
- External integrations (OIDC, GitHub) are tested against local fakes/mock
  transports; Phase 7 acceptance must not require paid cloud accounts.
- Evidence is appended to `docs/phase7-acceptance.md` without rewriting
  historical Phase 4–6 records.

## Phase acceptance criteria

Phase 7 is complete only when all of the following are recorded:

1. The React/TypeScript SPA is built in CI and served by the existing FastAPI
   image at `/app/`; OIDC login, local dev login, RBAC, CSRF, and CSP are tested.
2. The legacy dashboard is retired or explicitly kept as a documented fallback
   with no feature divergence.
3. A mocked GitHub pull-request flow drives a scan to a check result, and
   diff-aware PR policy distinguishes introduced from pre-existing findings.
4. New IaC/dependency checks and benchmark evidence are committed, with no
   regression in existing quality and service gates.
5. Shared multi-replica quota behavior and load/soak results are recorded.
6. Production launch remains explicitly deferred; no document claims a live
   production deployment.

## Implementation status

Phase 7 is **in progress**. Work item 1 Slice 1 was implemented and locally
verified on 2026-12-29; the interactive SPA management slice and Evidence
Docket redesign were implemented and locally verified on 2026-12-31; the
browser-driven end-to-end scan/evidence/SARIF flow through the SPA UI was
implemented and locally verified on 2027-01-02. The evidence is recorded in
[`phase7-acceptance.md`](phase7-acceptance.md). Work items 2–5 remain planned.

Implemented in Slice 1:

- `frontend/` React 19 + TypeScript strict + Vite 8 + Tailwind CSS v4 + React
  Router + TanStack Query scaffold with ESLint, Vitest, Testing Library, and a
  committed lockfile. CI has a `frontend` job, and `docker/service.Dockerfile`
  builds the bundle in a digest-pinned Node 22 stage then copies only static
  `dist/` into the Python runtime image; no Node runtime is added.
- Same-origin FastAPI SPA serving at `/app/` with a restrictive CSP and security
  headers, `no-store` HTML, immutable hashed assets, deep-link fallback,
  traversal/missing-asset `404`s, and `503` when the bundle is absent. Legacy
  `/dashboard/{tenant}` remains available.
- Browser authentication with an `HttpOnly`, `SameSite=Lax`, path-`/` session
  cookie (`Secure` configurable): opt-in local dev token exchange via
  `POST /api/v1/auth/session` (`SECURITY_SERVICE_DEV_LOGIN` defaults to false
  and is explicitly false in the Kubernetes base ConfigMap), OIDC Authorization
  Code + PKCE with state and nonce, `GET /api/v1/auth/config`,
  `GET /api/v1/auth/csrf`, `GET /api/v1/me/tenants`, logout, and revocation.
  Cookie-authenticated mutations require a matching `X-CSRF-Token`; bearer API
  clients remain CSRF-exempt.
- Append-only audit events with Alembic migration `a8e1c0d44b17` for sign-in,
  sign-out, member/role changes, finding triage, and override actions, exposed
  read-only at `GET /api/v1/tenants/{tenant}/audit` and the overview audit view.
- SPA sign-in page (OIDC and opt-in local token), tenant switcher, sign-out,
  and read-only overview covering repository risk, blocking findings, policy
  reports/violations, expiring overrides, model usage/drift, evidence health,
  and audit trail.
- Backend SPA/cookie/CSRF/OIDC/audit tests, frontend tests, and Compose smoke
  steps 7–12 for SPA headers/assets, browser sign-in, CSRF-protected member
  mutation plus audit trail, CSRF-protected logout, and a browser-driven SPA
  flow that signs in, submits a scan, observes `BLOCK`, verifies evidence, and
  downloads the SARIF artifact.

Implemented in the interactive SPA management slice and Evidence Docket
redesign:

- Interactive workspace routes and actions under `/app/t/{tenant}`:
  repositories (client-side search and permission-gated registration);
  scans (repository filter, scan submission with optional model metadata,
  active-job polling, scan detail, queued cancellation, and running-job
  cancellation requests); findings (server-side severity/repository/remediation
  filters and triage status/note updates, with notes kept in audit detail only);
  overrides (state filtering, immediate-active creation with no approval
  endpoint, and revocation); members (add, role update, and removal with the
  last-administrator guard); policy reports (summary counts, namespace cards,
  forwarded report list, report detail with result filters and
  violation-to-report links); and scan evidence (verification, signed receipt
  JSON download, and SARIF/SBOM artifact downloads). Mutation controls are
  hidden when the tenant role lacks permission, while RBAC and CSRF remain
  enforced server-side.
- Evidence Docket visual system: daylight paper ledger surfaces with hairline
  rules, solid Ink navigation rail and dark panels, Newsreader display headings,
  Instrument Sans UI text, and JetBrains Mono identifiers/evidence using
  self-hosted OFL fonts only. The refined flat two-link BrandMark is carried
  across the sidebar, mobile drawer, sign-in lockup, favicon, and README lockup.
  Existing routes, links, forms, filters, permission gates, and strict CSP
  behavior are preserved; the sign-in page uses a dynamic split Evidence Docket
  stage with a ledger grid, animated evidence receipt, concise headline, and
  trust strip alongside the sign-in card, keeping its local/OIDC controls and
  error/loading/retry states. Developer OpenAPI links are removed from the
  sign-in, sidebar, and no-membership UI while `/docs` remains available.
- Frontend tests expanded to 3 files / 16 tests covering sign-in, navigation,
  CSRF, and the interactive management screens; final local build, browser
  desktop/mobile checks, and the 12-step Compose smoke run are recorded in
  [`phase7-acceptance.md`](phase7-acceptance.md).

Completed in work item 1 on 2027-01-02:

- Step 12 of `scripts/compose_smoke.py` drives the built SPA in a headless
  Chromium-based browser over the Chrome DevTools Protocol (Chrome, Chromium,
  or Edge auto-discovered; override with `AIDA_BROWSER_BIN` or `--browser`).
  It signs in with the local token, opens Scans from the navigation, submits a
  fresh scan for the `smoke` repository, waits for `succeeded` / `BLOCK` /
  verified evidence in the scan detail view, clicks Verify evidence, and
  downloads the SARIF artifact through the SPA link, validating the resulting
  SARIF JSON. The flow runs after the existing bearer API checks, so steps 2–6
  remain as direct API coverage.
