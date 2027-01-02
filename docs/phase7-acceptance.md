# Phase 7 acceptance record

This record captures local verification evidence for Phase 7 work item 1:
Slice 1 (the secure React/TypeScript SPA, browser sign-in, cookie/CSRF session
authentication, audit storage/view, and read-only tenant overview), the
interactive SPA management slice, the Evidence Docket redesign, and the
browser-driven Compose flow that signs in through the SPA, submits a scan,
observes `BLOCK`, verifies evidence, and downloads the SARIF artifact through
the SPA UI. It is not a Phase 7 completion record. Work items 2–5 remain
planned. Real cloud production launch remains deferred and operator-owned; no
document here claims a live production deployment.

Evidence was collected on 2026-12-29 through 2027-01-02 from the working tree on
branch `phase7/plan` based on commit `317546a0006b4bbb4841b391532e62154b6ff703`.

## Environment

| Component | Version / reference |
|---|---|
| Host | Local Windows development host (PowerShell) |
| Python | 3.13.7 virtualenv; pytest 9.2.0, Ruff 0.17.6, mypy 2.4.1 |
| Node / npm | Node v22.18.0 / npm 11.8.0 |
| Docker | Engine 29.9.3 / Compose v5.7.0 |
| Compose image | Locally built `aida-service:local` from the working tree |
| Browser (step 12) | Headless Microsoft Edge 159.0.4402.78 over the Chrome DevTools Protocol; the smoke script auto-discovers Chrome/Chromium/Edge and accepts `AIDA_BROWSER_BIN` or `--browser` |
| PostgreSQL | `postgres:16-alpine@sha256:38fc304aa5b136f221507ef048367b45c83eb46f171b72bb944de128966a79d6` |
| Kustomize (validation only) | v5.8.3 downloaded to a temporary directory |
| Frontend build | Vite 8.4.6, React 19, TypeScript 5.9, Tailwind CSS v4, TanStack Query, React Router; self-hosted Newsreader (display), Instrument Sans (UI), and JetBrains Mono (identifiers/evidence) variable fonts, all under OFL |

The Compose stack used local development sign-in (`DEV_LOGIN=true` from
`.env.example`) over HTTP with `SESSION_COOKIE_SECURE=false`. That is a local
configuration only; the base Kubernetes ConfigMap sets
`SECURITY_SERVICE_DEV_LOGIN: "false"`.

## Automated checks

| Check | Result |
|---|---|
| `.venv\Scripts\python.exe -m pytest tests\service -q` | `128 passed in 46.30s` |
| `.venv\Scripts\python.exe -m ruff check .` | `All checks passed!` |
| `.venv\Scripts\python.exe -m ruff format --check .` | `216 files already formatted` |
| `.venv\Scripts\python.exe -m mypy src` | `Success: no issues found in 68 source files` |
| `npm run typecheck` (in `frontend/`) | passed |
| `npm run lint` (in `frontend/`) | passed |
| `npm test` (in `frontend/`) | `3 passed (3)` test files, `16 passed (16)` tests |
| `npm audit --omit=dev --audit-level=high` | `found 0 vulnerabilities` |
| `npm run build` (in `frontend/`) | passed; emitted `dist/index.html` (0.71 kB; gzip 0.39 kB), `dist/assets/index-BGtPuga_.css` (57.78 kB; gzip 10.47 kB), `dist/assets/index-BheiyQwH.js` (445.36 kB; gzip 126.73 kB), `dist/assets/instrument-sans-latin-variable-BbzFLZTg.woff2` (30.09 kB), `dist/assets/jetbrains-mono-latin-variable-xHmpkLLx.woff2` (39.54 kB), and `dist/assets/newsreader-latin-variable-s-izfB6B.woff2` (132.00 kB) |
| `docker compose config --quiet` | exit `0` |
| `scripts/validate_manifests.py --kustomize <kustomize>` | `kubernetes/dev`, `kubernetes/staging`, `kubernetes/production`, `kyverno/audit`, `kyverno/enforce`, `argocd`, `kubernetes/opt-in-components`, and `observability` all `ok` |
| `git diff --check` | no whitespace errors |
| `.venv\Scripts\python.exe scripts\compose_smoke.py` | passed all 12 steps, including the browser-driven SPA flow (output below) |

Backend tests include the new SPA/auth suite, mocked OIDC Authorization Code +
PKCE suite (valid login, invalid state/nonce, invalid token, provider denial,
membership isolation, settings validation, CSRF/RBAC/logout, audit filtering
and sanitization), and env-default coverage confirming
`SECURITY_SERVICE_DEV_LOGIN` defaults to `false`. Frontend tests cover local
and OIDC sign-in, SentinelChain branding and per-route document titles, no
browser-storage token persistence, routed workspace page navigation,
CSRF header behavior, unauthorised events, 204 responses, redacted validation
errors, and the interactive management screens: scan submission and queue/detail
navigation, evidence verification and receipt/artifact downloads, queued and
running scan cancellation semantics, finding filters and triage updates,
override creation/revocation, member role management with the last-administrator
guard, policy report drill-down and result filters, repository onboarding, and
permission-hidden mutation controls.

## Image and runtime verification

`docker compose build api worker` succeeded with the `frontend-builder` stage
using the digest-pinned `node:22-bookworm-slim` base, producing the same
frontend asset names in both builds. A read-only runtime probe of the built
image ran:

```bash
docker run --rm --read-only --tmpfs /tmp aida-service:local python -c \
  "import pathlib, shutil; print('node_binary:', shutil.which('node')); print('dist_files:', sorted(str(p.relative_to('/app/frontend/dist')) for p in pathlib.Path('/app/frontend/dist').rglob('*') if p.is_file()))"
```

Output:

```text
node_binary: None
dist_files: ['assets/index-BheiyQwH.js', 'assets/index-BGtPuga_.css', 'assets/instrument-sans-latin-variable-BbzFLZTg.woff2', 'assets/jetbrains-mono-latin-variable-xHmpkLLx.woff2', 'assets/newsreader-latin-variable-s-izfB6B.woff2', 'favicon.svg', 'index.html']
```

The rebuilt stack started `api`, `postgres`, and `worker` healthy after the
migration job exited `0`. The runtime image contains the static Vite bundle at
`/app/frontend/dist` (HTML, JS, CSS, vendored fonts, and the SVG favicon) and no
Node.js binary. The UI uses the existing strict CSP with no inline
scripts/styles, no CDN assets, and self-hosted fonts only. The Evidence Docket
redesign uses a daylight paper ledger (`Docket`/`Paper` surfaces with hairline
`Rule` borders), a solid Ink navigation rail, flat panels without glow or
gradient decoration, Newsreader display headings, Instrument Sans UI text, and
JetBrains Mono for identifiers and evidence. The BrandMark was refined to a flat
two-link mark (mint and brass arcs on an ink tile), replacing the earlier
variant G across the sidebar, mobile drawer, sign-in lockup, favicon, and README
lockup. The legacy ink palette for dark surfaces is unchanged. The sign-in page
uses a split Evidence Docket stage with a drifting ledger grid, an animated
evidence-receipt visual, the concise headline “Security posture, with receipts.”,
and a short trust strip, paired with a single sign-in card. Local/OIDC controls
and all error, loading, retry, and CSRF behavior are preserved, with reduced
motion honoring the global media query. Developer OpenAPI links are not shown
in the product UI; `/docs` remains directly accessible.

Local browser verification used headless Edge over CDP at desktop
(`1440×1000`) and mobile (`390×844`, mobile emulation) viewports after signing
in through the local dev token exchange with a short-lived service token. It
covered the overview, repositories, scans, scan detail (including the ink
evidence-verification and signed-receipt panels), findings, policy reports,
policy report detail, overrides, model usage, members, audit trail, sign-in, and
the mobile navigation drawer. All 11 workspace routes reported per-route
document titles (for example, `Overview · Demo · SentinelChain`,
`Audit trail · Demo · SentinelChain`), no document-level horizontal overflow
(`document.documentElement.scrollWidth` equal to the viewport width), no console
errors, and empty `localStorage`/`sessionStorage`. Wide data tables on
repositories, scans, members, and policy reports scroll inside their own
containers at `390px`. The sign-in page reported `Sign in · SentinelChain`, no
overflow, and empty storage; its only console entries were the expected
unauthenticated `401` bootstrap responses for `/api/v1/me` and
`/api/v1/me/tenants`. Visual checks for policy report states used locally
seeded Compose demo data (three forwarded policy reports with
pass/fail/warn/error/skip checks); no production data was used.

The SPA serves deep links for each route through the same `/app/` index
fallback, and legacy hash bookmarks on the tenant index redirect to the matching
route. After the final sign-in redesign and BrandMark refinement, the rebuilt
static bundle was rechecked in headless Edge at `1440×1000`, `768×1024`, and
`390×844`. The sign-in page rendered the split Evidence Docket stage, the brand
lockup, the sign-in card, and the service-token form with no `API reference`
link or text. At all three viewports it reported `Sign in · SentinelChain`, no
horizontal overflow, empty storage, and only the expected unauthenticated `401`
bootstrap responses for `/api/v1/me` and `/api/v1/me/tenants`. Developer OpenAPI
links were removed from the sign-in page, sidebar, and no-membership state so
the product UI stays focused on workspace tasks; the FastAPI OpenAPI docs
remain served directly at `/docs`. The refreshed mark is also used in the
authenticated sidebar and mobile drawer, favicon, and README lockup.

## Live HTTP and Compose smoke verification

`GET http://127.0.0.1:8080/app/` returned `200 OK` with:

- `cache-control: no-store`
- `content-security-policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`
- `x-content-type-options: nosniff`
- `x-frame-options: DENY`
- `referrer-policy: no-referrer`
- `permissions-policy: camera=(), microphone=(), geolocation=(), payment=(), usb=()`
- `cross-origin-opener-policy: same-origin`
- `cross-origin-resource-policy: same-origin`
- `vary: Accept-Encoding` (GZip middleware enabled)

`GET /app/assets/instrument-sans-latin-variable-BbzFLZTg.woff2` returned
`200 OK` with `content-type: font/woff2`,
`cache-control: public, max-age=31536000, immutable`, and the SPA security
headers (including `x-content-type-options: nosniff`).

`GET /api/v1/auth/config` under the local Compose development configuration
returned `{"oidc_enabled":false,"dev_login_enabled":true}`; no OIDC secret or
token is returned.

`python scripts/compose_smoke.py` passed all 12 steps against the rebuilt stack:

```text
1. Health checks (http://127.0.0.1:8080)
2. Repository 'smoke'
   already registered
3. Submit scan for commit 0000000000000000000000000000000000000000
   job edda7ef4-c952-4294-9feb-0c5d33b68c2d
4. Wait for the worker
   decision=BLOCK evidence_verified=true
5. Verify stored evidence
6. List and download the SARIF artifact
   1099 bytes, digest=sha256:487d8e6e7859...
7. SPA shell, security headers, and static assets
   shell, deep link, headers, and cache policy verified
8. Browser sign-in, cookie session, and CSRF token
   HttpOnly cookies, /me/tenants, and CSRF lifecycle verified
9. Legacy /dashboard/{tenant} remains available
   legacy dashboard rendered
10. CSRF-protected mutation and audit trail
   CSRF enforcement, member mutation, and audit events verified
11. Logout requires CSRF and clears the session
   session revoked and cookies cleared
12. Browser-driven SPA flow: scan, BLOCK, evidence, SARIF download
   job 6b93a6fb-fb37-451c-b862-a5b8469332c0 decision=BLOCK evidence verified via SPA
   downloaded SARIF artifact via SPA (1099 bytes)

Compose smoke test passed.
```

The smoke script uses only the Python standard library and a local
Chromium-based browser for step 12, and redacts auth error bodies. Step 7
verifies the SPA shell, security headers, asset caching, deep links, and
missing-asset `404`; step 8 verifies cookie flags, `/api/v1/me`,
`/api/v1/me/tenants`, and CSRF lifecycle; step 10 confirms missing/wrong CSRF
is rejected with `403`, a valid CSRF header permits a cookie-authenticated
member mutation, and audit entries contain no token or CSRF value; step 11
verifies logout requires CSRF and clears cookies; step 12 launches headless
Chrome/Chromium/Edge over the Chrome DevTools Protocol with a temporary profile
(override discovery with `AIDA_BROWSER_BIN` or `--browser`), signs in with the
local service token, opens Scans from the SPA navigation, submits a fresh scan
for the `smoke` repository, waits for the scan detail view to show `succeeded`,
`BLOCK`, and verified evidence, clicks Verify evidence and waits for the valid
verification notice, then clicks the SARIF download link and parses the
downloaded JSON to confirm it is a SARIF report with `runs`. It fails on
uncaught browser JavaScript exceptions, removes its temporary profile and
download directory, and never prints the token. Mismatched CSRF header/cookie
values are covered by the backend SPA/auth tests.

## Scope notes and remaining work

- Legacy `/dashboard/{tenant}` remains available and tested as a fallback; it
  has not been retired.
- The interactive SPA screens cover repository search/onboarding; scan
  submission with optional model metadata, repository filtering, live polling
  while queued/running, scan detail, queued-job cancellation, and running-job
  cancellation requests; finding severity/repository/remediation filters and
  triage status/note updates (notes are recorded in audit detail only);
  override creation (active immediately, with no separate approval endpoint),
  state filtering, and revocation; member add/role update/removal with the
  last-administrator guard; policy report namespace summaries, report list,
  report drill-down with result filters, and violation-to-report links;
  evidence verification, signed receipt JSON download, and SARIF/SBOM artifact
  downloads; plus the existing overview, model usage/drift, and audit trail
  views. Controls are hidden when the tenant role lacks the permission, while
  every mutation remains server-enforced with RBAC and CSRF.
- Steps 2–6 of the Compose smoke exercise scan submission, `BLOCK`, evidence
  verification, and SARIF download through the bearer API client, while step 12
  performs the same flow through the built SPA UI in a headless browser. The
  SPA screens are also covered by frontend tests with a mocked API and by local
  browser visual checks over local seeded data.
- OIDC tests use a local mock provider. Kubernetes OIDC client credentials are
  operator-managed via the existing external secret path; no production
  identity provider or production secrets were provisioned for this run.
- Shared rate-limit/revocation behavior under multiple replicas, load/soak
  evidence, GitHub pull-request integration, diff-aware scanning, and IaC/
  dependency detection remain planned for later Phase 7 work items.
- The production overlay and `aida-policies-enforce` remain manually synced
  with no auto-merge or auto-sync; production data, managed PostgreSQL/PITR,
  backup/restore drills, object storage lifecycle, monitoring/Alertmanager,
  DNS/TLS, edge rate limiting, and secret-store provisioning remain
  operator-owned. Production must not install in-cluster PostgreSQL, object
  store, backup, or retention resources.
