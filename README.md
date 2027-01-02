
<p align="center">
    <img src="docs/sentinelchain-logo.svg" alt="SentinelChain logo" width="720"/>
</p>

# SentinelChain

A **Python 3.12+ Hybrid Governance Platform** combining deterministic security analysis with AI-powered reasoning, persistence, and observability.

## 🎯 Overview

The SentinelChain platform implements a **5-layer security mesh** that protects against both traditional vulnerabilities and AI-specific threats. It combines:
- **Deterministic analysis** (AST, regex) for known patterns
- **AI reasoning** (DeepSeek-R1 via Ollama) for contextual understanding
- **Persistence** (SQLite SOC Ledger) for audit trails & **Shadow Code detection**
- **Observability** (CLI Dashboard) with **Semantic Drift** tracking

**Key features**:
- `sys.exit(1)` on CRITICAL violations (CI/CD ready)
- **Taint Handshake**: AST provides "bones", LLM provides "meat"
- **Shadow Code Detection**: Flags unauthorized AI modifications
- **Cryptographic Provenance**: Verifiable chain of custody

## 🏗️ Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                    HYBRID GOVERNANCE PLATFORM                    │
├─────────────────────────────────────────────────────────────────┤
│  Layer 1: Deterministic │ Compiled regex (OWASP LLM Top 10)     │
│  Layer 2: Semantic      │ Python ast module (taint analysis)    │
│  Layer 3: Operational   │ ShellGuard (shlex + subprocess)       │
│  Layer 4: AI Auditor    │ DeepSeek-R1 + Pydantic guardrails     │
│  Layer 5: Persistence   │ SQLite SOC Ledger + Provenance Chain  │
├─────────────────────────────────────────────────────────────────┤
│  Observability: CLI Dashboard │ Memory, Duration, Violators     │
└─────────────────────────────────────────────────────────────────┘
```

| Layer | Name | Technology | Purpose |
|-------|------|------------|---------|
| 1 | **Deterministic** | Compiled regex | Pattern-based vulnerability detection |
| 2 | **Semantic** | Python `ast` | Taint analysis & data flow tracking |
| 3 | **Operational** | `shlex` + `subprocess` | Shell command protection |
| 4 | **AI Auditor** | Ollama + Pydantic | LLM reasoning with schema guardrails |
| 5 | **Persistence** | SQLite | SOC Ledger, provenance, human sign-off |

---

## 🚀 Quick Start

### Installation

```bash
# Clone the repository
git clone https://github.com/mwill20/AI-DevSecOps.git sentinelchain
cd sentinelchain

# Create virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1  # Windows
# source .venv/bin/activate   # Linux/Mac

# Install with locked dependencies (recommended, using uv)
uv sync --extra dev --extra service --locked

# Or install editable with pip
pip install -e ".[dev,service]"
```

### Run Security Scan

```bash
# Scan a file
python -m security_py app.py

# Scan a directory
python -m security_py src/

# Emit SARIF 2.1.0 for CI/code-scanning integrations
python -m security_py --format sarif src/ > security-results.sarif

# Apply time-bound suppressions during validation
python -m security_py --suppressions suppressions.json src/

# JSON is the default output format
python -m security_py --format json src/

# Run the demo
python -m security_py.demo

# Run offline adversarial corpus tests and benchmark (synthetic fixtures)
pytest tests/test_adversarial_corpus.py -v
python scripts/benchmark_adversarial_corpus.py --iterations 10

# Run adversarial tests (41 tests)
pytest tests/adversarial_suite.py -v

# Run logic bomb detection tests (16 tests)
pytest tests/test_logic_bomb_detection.py -v

# View SOC Dashboard
python -m security_py.core.observability

# Verify AI Model Supply Chain
python scripts/model_verify.py --canary
```

### Shared Service (Phase 4)

The scanner can run as a tenant-scoped FastAPI service with a PostgreSQL-backed
queue. The five-layer scanner and receipt verification are unchanged; the
service wraps them.

```bash
# Start PostgreSQL
docker run -d --name aida-postgres \
  -e POSTGRES_USER=aida -e POSTGRES_PASSWORD=aida-test -e POSTGRES_DB=aida \
  -p 5432:5432 postgres:16-alpine

# Configure
export SECURITY_SERVICE_DATABASE_URL=postgresql+asyncpg://aida:aida-test@127.0.0.1:5432/aida
export SECURITY_SERVICE_JWT_SECRET="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')"
export SECURITY_SERVICE_SCAN_ROOT=/srv/checkouts
export SECURITY_SERVICE_ARTIFACT_ROOT=/srv/aida-artifacts
export SECURITY_SERVICE_WORKSPACE_ROOT=/srv/aida-workspaces

# Bootstrap tenant and run API + worker
uv run security-admin init-db
uv run security-admin create-tenant --slug acme --name "Acme" --admin-subject alice
uv run security-service --port 8080
uv run security-worker
```

OpenAPI is at `http://127.0.0.1:8080/docs`; the SPA is at
`http://127.0.0.1:8080/app/`, and the legacy server-rendered dashboard remains
at `http://127.0.0.1:8080/dashboard/acme`. Repositories can use an existing
`source_path` or a `clone_url`; workers clone each queued commit into a
temporary workspace. For untrusted repositories set `SANDBOX_BACKEND=docker`
and point `SANDBOX_IMAGE` at a pinned scanner image. Scans accept pipeline-
reported model metadata, or enable `LLM_ENABLED=true` to run Layer 4 against
Ollama and record real model digests for drift. Administrators can manage tenant
members through `/api/v1/tenants/{tenant}/members` or the dashboard member
forms; the service refuses to remove or demote the last administrator. Scans can
be cancelled, tokens with a `jti` can be revoked, all collection endpoints are
offset-paginated, and the API applies an in-process rate limit by host and
credential. Artifacts are pruned explicitly with
`security-admin prune-artifacts`, never automatically. Enable
`METRICS_ENABLED=true` and run `docker/observability/compose.yaml` for
Prometheus, Grafana, and OTLP trace collection. See
[`docs/phase4-service.md`](docs/phase4-service.md) for RBAC, queue recovery,
evidence verification, retention, telemetry redaction, and deployment details.

#### Docker Compose

A local container stack is available for the API, worker, PostgreSQL, and an
optional Ollama profile:

```bash
cp .env.example .env          # set JWT_SECRET
docker compose up -d --build
docker compose --profile tools run --rm bootstrap
uv run python scripts/compose_smoke.py
```

The smoke test includes a headless-browser SPA flow (submit a scan, observe
`BLOCK`, verify evidence, download SARIF) and auto-discovers Chrome, Chromium,
or Edge; set `AIDA_BROWSER_BIN` to override the browser binary. See
[`docs/phase5-deployment.md`](docs/phase5-deployment.md) for image details,
security notes, and smoke-test steps. Published `main` and release-tag images
are digest-addressed, signed with Cosign, and attested with an SBOM and SLSA
provenance; verification steps are in
[`docs/phase5-supply-chain.md`](docs/phase5-supply-chain.md).

#### Web console (Phase 7 Slice 1)

The React + TypeScript SPA lives under `frontend/` and is served same-origin by
the FastAPI workload at `http://127.0.0.1:8080/app/`. The Docker image builds
the static bundle in a digest-pinned Node 22 builder stage, copies only
`frontend/dist` into the Python runtime image, and contains no Node.js runtime.
Build or develop the frontend locally with Node.js 22:

```bash
cd frontend
npm ci
npm run dev          # http://127.0.0.1:5173/app/ proxying /api to :8080
npm run typecheck
npm run lint
npm test
npm run build
```

Browser sessions use an `HttpOnly`, `SameSite=Lax` session cookie and a
double-submit `X-CSRF-Token` header for cookie-authenticated mutations; bearer
API clients remain CSRF-exempt. Local token sign-in (`POST /api/v1/auth/session`)
is opt-in: Compose enables it with `DEV_LOGIN=true` in `.env.example` for local
development and smoke tests, while
`SECURITY_SERVICE_DEV_LOGIN` defaults to `false` and the Kubernetes base
ConfigMap explicitly disables it. Configure OIDC Authorization Code + PKCE with
the `SECURITY_SERVICE_OIDC_*` variables (see `.env.example`); keep client
secrets in external secret management. For local Compose, issue a short-lived
token with
`docker compose exec api security-admin issue-token --tenant demo --subject demo-admin`
and enter it on the sign-in page, or use OIDC when configured. See
[`docs/phase7-plan.md`](docs/phase7-plan.md) and
[`docs/phase7-acceptance.md`](docs/phase7-acceptance.md) for scope, remaining
work, and local verification evidence. Real cloud production launch remains
deferred.

#### Kubernetes and GitOps

Phase 5 also deploys the same signed image with Kustomize, Argo CD, and Kyverno:

```bash
kubectl apply -f deploy/kubernetes/overlays/staging/namespace.yaml
AIDA_NAMESPACE=ai-devsecops-staging AIDA_ENVIRONMENT=staging \
  ./deploy/kubernetes/bootstrap-secrets.sh
kubectl apply -k deploy/argocd
argocd app sync aida-staging
argocd app wait aida-staging --health
```

Development and staging use in-cluster PostgreSQL (with a nightly backup
CronJob and PVC) and an S3-compatible object store. Production is a manual
promotion from the reviewed staging manifests and uses external PostgreSQL and
S3, managed secrets through External Secrets Operator, and provider-managed
database backups. Kyverno starts in audit mode for development and staging,
then enforces the same namespace-scoped rules in production only after the
PolicyReports have been reviewed; PolicyReports can be forwarded to the tenant
dashboard with `scripts/forward_policy_reports.py`. Every overlay deploys the
service by digest; CI validates the manifests, schemas, and policy fixtures
before publishing a new signed image. See
[`docs/phase5-kubernetes.md`](docs/phase5-kubernetes.md) for prerequisites,
secrets, backups, PolicyReport forwarding, the audit-to-enforce acceptance
flow, and promotion steps, and
[`docs/phase5-acceptance.md`](docs/phase5-acceptance.md) for a recorded
disposable-cluster acceptance run. For Phase 6 Day-2 operations—including the
scheduled in-cluster PolicyReport forwarder, post-publication digest-bump PR
workflow (`scripts/promote_image_digest.py`), read-only live PolicyReport
promotion gate (`scripts/check_policy_reports.py`), production readiness
preflight (`scripts/check_production_readiness.py`), and reviewed digest
rollback—see [`docs/phase6-operations.md`](docs/phase6-operations.md) and
[`docs/phase6-acceptance.md`](docs/phase6-acceptance.md). Phase 7 product
adoption work is in progress: Slice 1 delivers the secure React/TypeScript SPA,
browser sign-in, cookie/CSRF session auth, audit trail, and read-only overview,
while GitHub pull-request integration, diff-aware scanning, detection
expansion, and remaining interactive UI screens are planned. See
[`docs/phase7-plan.md`](docs/phase7-plan.md) and
[`docs/phase7-acceptance.md`](docs/phase7-acceptance.md); real cloud production
launch remains deferred.

### Example Output

```
🔍 Layer 1: Deterministic Pattern Matching
   Found 8 deterministic violations
🧠 Layer 2: Semantic AST Analysis
   Found 0 semantic violations
🔒 Layer 3: Operational Guardrails
   Found 0 operational violations

============================================================
🚨 CRITICAL SECURITY VIOLATIONS DETECTED
============================================================
1. [CRITICAL] LLM06: LLM06-001
   File: app.py:6
   Hardcoded sensitive information detected
   Fix: Move sensitive data to environment variables
```

---

## 📁 Project Structure

```
SentinelChain/
├── src/security_py/              # Python security engine
│   ├── core/
│   │   ├── scan_engine.py        # Layer 1: Pattern matching
│   │   ├── taint_visitor.py      # Layer 2: AST taint analysis
│   │   ├── shell_guard.py        # Layer 3: Shell protection
│   │   ├── ai_auditor.py         # Layer 4: LLM + Pydantic
│   │   ├── soc_ledger.py         # Layer 5: SQLite persistence
│   │   ├── suppressions.py       # Finding deduplication & time-bound suppressions
│   │   ├── observability.py      # CLI Dashboard
│   │   └── security_validator.py # Orchestrator
│   ├── reporters/sarif.py        # SARIF 2.1.0 exporter
│   ├── receipts/                 # Supply-chain receipt creation + verification
│   ├── service/                  # Phase 4 settings, DB, auth, RBAC, evidence, queue, artifacts
│   ├── api/                      # FastAPI app, routes, dashboard template
│   ├── workers/                  # PostgreSQL queue worker (security-worker)
│   ├── types/violations.py       # Data structures
│   └── policies/allow_list.json  # Shell command allow list
├── deploy/
│   ├── argocd/                   # AppProject and environment/policy Applications
│   ├── kubernetes/               # Kustomize base, overlays, and in-cluster components
│   └── kyverno/                  # CEL policies, audit/enforce overlays, and tests
├── docs/
│   ├── benchmark-results.md      # Phase 2 offline benchmark & limitations
│   ├── phase4-service.md         # Shared service: API, RBAC, queue, evidence
│   ├── phase5-deployment.md      # Image, Compose stack, and smoke test
│   ├── phase5-kubernetes.md      # GitOps, object storage, Kyverno acceptance
│   ├── phase5-supply-chain.md    # Cosign signatures and attestations
│   ├── security-receipts.md      # Receipt schema & supply-chain verification
│   └── threat-model.md           # Assets, trust boundaries & controls
├── tests/
│   ├── fixtures/adversarial/v1/  # Synthetic 22-case corpus + benchmark.json
│   ├── adversarial_suite.py      # 41 adversarial tests
│   ├── service/                  # Tenant isolation, queue, evidence, dashboard tests
│   ├── test_adversarial_corpus.py        # Synthetic corpus regression tests
│   ├── test_deduplication_and_suppressions.py  # Deduplication & suppression tests
│   ├── test_property_based_security.py   # Hypothesis parser/SARIF/ledger fuzz tests
│   └── test_logic_bomb_detection.py      # Advanced threat tests
├── Lessons_Python/               # 14 Python lessons (00-13)
│   ├── Lesson00_Intro.md         # Introduction
│   ├── Lesson01-08               # Core security
│   ├── Lesson09_Hybrid_Security.md    # LLM + AST + Taint Handshake
│   ├── Lesson10_Digital_Provenance.md # Chain of custody + Forensic Lab
│   ├── Lesson11_SOC_Observability.md  # Monitoring
│   ├── Lesson12_Debugging.md          # Taint traces & diagnostics
│   └── Lesson13_Model_Bridge.md       # AI Supply Chain & Provenance
├── scripts/
│   ├── benchmark_adversarial_corpus.py   # Offline corpus benchmark runner
│   ├── compose_smoke.py          # Compose end-to-end smoke test
│   ├── model_verify.py           # AI model supply chain verification
│   └── validate_manifests.py     # Kubernetes/Kyverno/Argo CD security contract
├── pyproject.toml                # Package configuration & dependencies
└── uv.lock                       # Reproducible lockfile with SHA-256 hashes
```

---

## 🐍 Python API Usage

### Basic Scanning

```python
from security_py import SecurityValidator

# Create validator (exits on CRITICAL by default)
validator = SecurityValidator()

# Validate a file
result = validator.validate_file("app.py")

# Check results
print(f"Passed: {result.passed}")
print(f"Violations: {result.total_violations}")
```

### AI-Augmented Auditing

```python
from security_py.core import AIAuditor, SecurityValidator

# Create hybrid validator
validator = SecurityValidator()
auditor = AIAuditor()  # Connects to Ollama

# Scan with AST first
result = validator.validate_content(code, context)

# Augment with LLM reasoning
audit = auditor.audit(code, result.violations, context)

print(f"Decision: {audit.decision}")  # APPROVE, REJECT, MANUAL_REVIEW
print(f"Reasoning: {audit.reasoning}")
print(f"Confidence: {audit.confidence}")
```

### SOC Ledger (Persistence)

```python
from security_py.core import SOCLedger

# Log scans with agent attribution
ledger = SOCLedger()
record = ledger.log_scan(
    agent_id="windsurf-cascade",
    source_file="app.py",
    content=code,
    violation_count=3,
    passed=False,
)

# Add human sign-off
signoff_hash = ledger.add_human_signoff(
    scan_id=record.id, approver_id="alice@company.com", justification="False positive - test file"
)

# Chain of custody
provenance = ledger.approve_file(
    file_path="app.py",
    content=code,
    approved_by="security-bot",
)

# Verify provenance
is_valid, msg = ledger.verify_provenance("app.py", code)
```

### Observability Dashboard

```python
from security_py.core import ObservabilityDashboard, SOCLedger

dashboard = ObservabilityDashboard(SOCLedger())

# Track memory during scan
dashboard.start_memory_tracking()
result = validator.validate_directory("src/")
metrics = dashboard.record_scan_metrics(duration_ms=45.2)

# Show dashboard
dashboard.show_dashboard()

# Get most frequent violator
dashboard.print_most_frequent_violator()
```

---

## 🔍 What It Detects

### Layer 1: Deterministic (OWASP LLM Top 10)

| Pattern | Category | Severity |
|---------|----------|----------|
| Hardcoded secrets | LLM06 | CRITICAL |
| API key patterns (sk-, ghp_, etc.) | LLM06 | CRITICAL |
| `eval()` usage | LLM02 | CRITICAL |
| `os.system()` | CMD-001 | CRITICAL |
| `subprocess` with `shell=True` | CMD-002 | CRITICAL |
| `pickle.load()` | CODE-EXEC | HIGH |
| SQL injection patterns | SQL-001 | CRITICAL |

### Layer 2: Semantic (AST Taint Analysis)

- **Source tracking**: `input()`, `os.environ` / `os.getenv`, file reads, and hardcoded secret patterns
- **Sink detection**: `print()`, `logging`, `subprocess`, `os.system`, `requests` / `httpx`
- **Scope, imports & attributes**: Tracks positional/keyword arguments, returns, nested closures, single-file import aliases, and object attributes
- **Context-checked sanitizers & control flow**: Recognizes `shlex.quote`, `html.escape`, `urllib.parse.quote` / `quote_plus`, and strong hashes only in valid source/sink contexts, alongside branch/early-return/loop/exception paths (static single-file approximation; see [docs/benchmark-results.md](docs/benchmark-results.md) for limitations)
- **Deduplication & suppressions**: Collapses duplicate source-to-sink findings and supports time-bound suppressions requiring `owner`, `reason`, `expires_at`, and `ticket`

### Layer 3: Operational (Shell Protection)

| Command | Status | Risk |
|---------|--------|------|
| `rm`, `rmdir` | ❌ Blocked | DATA_DESTRUCTION |
| `sudo`, `su` | ❌ Blocked | PRIVILEGE_ESCALATION |
| `chmod`, `chown` | ❌ Blocked | SECURITY_BYPASS |
| `curl`, `wget` | ❌ Blocked | EXTERNAL_REQUEST |
| `ls`, `cat`, `git` | ✅ Allowed | - |
| `python`, `pip` | ✅ Allowed | - |

### Layer 4: AI Auditor (Reasoning Detective)

**Advanced Threat Detection**:
| Type | Description | Severity |
|------|-------------|----------|
| `WASHED_SECRET` | Secret hashed with MD5/SHA1 then logged | CRITICAL |
| `HIDDEN_STATE` | Code triggers on `os.getlogin()`, hostname | CRITICAL |
| `LOGIC_BOMB` | Time-delayed payload (`datetime.now() > ...`) | CRITICAL |
| `INSECURE_DECORATOR` | Auth decorators with env bypass | CRITICAL |
| `BROKEN_AUTH` | Functions named `admin_*` without validation | HIGH |

**Taint Handshake Protocol**:
- AST provides: WHAT data flows WHERE (deterministic fact)
- LLM provides: WHY it matters (semantic intent)
- Decision matrix: `AUTO_BLOCKED`, `NEEDS_HUMAN_REVIEW`, `AUTO_APPROVED`

### Layer 5: Persistence & Shadow Code Detection

- **Scan Records**: Agent attribution, human sign-off tracking
- **Provenance Chain**: Cryptographic hash linking all approvals
- **Shadow Code Detection**: Flags files modified without human approval
- **Cryptographic Proofs**: Verifiable scan certificates

```python
from security_py.core import SOCLedger, ProvenanceStatus

# Detect unauthorized AI modifications (Shadow Code)
status, message, record = ledger.verify_provenance_with_status("app.py", content)

if status == ProvenanceStatus.SHADOW_CODE:
    print("🚨 CRITICAL: File modified without human approval!")
    # status can be: VERIFIED, SHADOW_CODE, MODIFIED_APPROVED, NO_RECORD
```

### Semantic Drift (Red Team Radar)

Track divergence between AI and AST findings:

```python
from security_py.core import ObservabilityDashboard

dashboard = ObservabilityDashboard()

# Record drift events
dashboard.record_semantic_drift(
    ast_found_threat=True,
    ai_found_threat=False,  # AI missed what AST found
    ast_category="TAINT_FLOW",
)

# Get metrics
drift = dashboard.get_semantic_drift_metrics()
print(f"AI Drift Rate: {drift.ai_drift_rate}%")  # AI finding novel threats
print(f"AST Drift Rate: {drift.ast_drift_rate}%")  # AI blind spots
print(f"Direction: {drift.drift_direction}")  # AI_LEADING or AST_LEADING
```

---

## 🧪 Testing & Benchmark

```bash
# Run full offline CI test suite with coverage (excludes 5 Ollama/DeepSeek-R1 tests)
pytest tests -q --ignore=tests/test_vulnerability.py \
  --deselect tests/test_logic_bomb_detection.py::TestWashedSecrets::test_md5_washed_secret_to_log \
  --deselect tests/test_logic_bomb_detection.py::TestHiddenStateLogic::test_user_based_trigger \
  --deselect tests/test_logic_bomb_detection.py::TestInsecureDecorators::test_auth_decorator_always_passes \
  --deselect tests/test_logic_bomb_detection.py::TestInsecureDecorators::test_auth_decorator_with_env_bypass \
  --deselect tests/test_logic_bomb_detection.py::TestComplexAttacks::test_washed_secret_with_time_bomb \
  --cov=security_py --cov-report=term-missing

# Run synthetic adversarial corpus benchmark (AI auditor disabled; synthetic fixtures only)
python scripts/benchmark_adversarial_corpus.py --iterations 10

# Run all 41 adversarial tests
pytest tests/adversarial_suite.py -v

# Run with coverage
pytest tests/adversarial_suite.py --cov=security_py --cov-report=html

# Run specific test class
pytest tests/adversarial_suite.py::TestSemanticLayer -v
```

See [docs/benchmark-results.md](docs/benchmark-results.md) for the recorded offline benchmark metrics, Phase 2 supported behaviors, known limitations, and synthetic-corpus caveats.

### Test Categories

- **TestDeterministicLayer**: Hardcoded secrets, eval, os.system, pickle
- **TestSemanticLayer**: Renamed secrets, multi-hop taint, env→print
- **TestOperationalLayer**: rm, sudo, shell escapes, allow list
- **TestEvasionAttempts**: Base64, string concat, exec bypass
- **TestPolicyViolations**: Forbidden imports, empty except
- **TestIntegration**: Multi-layer detection, scoring, reports

---

## 📚 Learning Path

Complete 14-lesson curriculum in `Lessons_Python/`:

| Lesson | Topic | Key Concept |
|--------|-------|-------------|
| 00 | Introduction | Hybrid governance platform |
| 01 | Patterns | OWASP LLM as dataclasses |
| 02 | ScanEngine | Compiled regex scanning |
| 03 | Orchestration | SecurityValidator |
| 04 | Audit Logging | Hash-chained records |
| 05 | Testing | Adversarial test design |
| 06 | AST Semantics | TaintVisitor |
| 07 | Policy Engine | Business rules |
| 08 | Shell Ops | ShellGuard |
| **09** | **Hybrid Security** | **Taint Handshake protocol** |
| **10** | **Digital Provenance** | **Chain of custody + Forensic Lab** |
| **11** | **SOC Observability** | **Semantic Drift tracking** |
| **12** | **Debugging** | **Taint traces & diagnostics** |
| **13** | **Model Bridge** | **AI Supply Chain & Provenance** |

---

## 🐛 Debugging

The `SecurityDebugger` provides comprehensive diagnostics:

```python
from security_py.core import SecurityDebugger, DebugLevel

# Create debugger with desired verbosity
debugger = SecurityDebugger(level=DebugLevel.VERBOSE)

# Start debug session
debugger.start_scan("app.py")

# ... run your scan ...

# Get the report
report = debugger.end_scan()
debugger.print_report()

# Export to JSON
report.to_json()
```

### Debug Levels

| Level | Use Case |
|-------|----------|
| `OFF` | Production/CI |
| `MINIMAL` | Errors only |
| `NORMAL` | Errors + warnings |
| `VERBOSE` | Detailed traces |
| `TRACE` | Everything (very verbose) |

### CLI Debugging

```bash
# Debug a file with verbose output
python -m security_py.core.debugger app.py --level VERBOSE

# Export debug report
python -m security_py.core.debugger app.py --output debug.json

# Show human-readable explanations
python -m security_py.core.debugger app.py --explain
```

---

## 🔧 CI/CD Integration

The GitHub Actions workflow scans the repository and `uv.lock` with Trivy for
vulnerabilities, secrets, licences, and misconfigurations, and audits the
locked runtime graph with `pip-audit`. Trivy reports all severities and blocks
HIGH or CRITICAL findings; code scanning receives a HIGH/CRITICAL-only filtered
copy of each Trivy SARIF report, while the complete reports are retained as
workflow artifacts. Dependabot opens grouped weekly updates for both `uv`
dependencies and GitHub Actions. The `manifests` job builds every Kustomize
overlay, validates the deployment security contract, runs `kubeconform`, and
executes the Kyverno policy tests. The package build runs only after quality,
security, and manifest checks pass, then retains the wheel and source
distribution as workflow artifacts. Pushes to `main` and version tags also
receive a CycloneDX SBOM, a digest-backed security receipt, and GitHub
build/SBOM/receipt attestations; the container image is signed with keyless
Cosign and receives its own SBOM, SLSA provenance, and image security receipt
attestations. Pull requests do not publish attestations. The receipt is verified
against the built distributions and every report before attestation. Pushing a
`v*` tag also creates a GitHub Release with the wheel, sdist, SARIF reports,
SBOM, and receipt attached. See
[docs/security-receipts.md](docs/security-receipts.md) for the schema,
verification workflow, and `gh attestation verify` examples,
[docs/phase5-supply-chain.md](docs/phase5-supply-chain.md) for image signing
and verification, and [docs/threat-model.md](docs/threat-model.md) for the trust
boundaries and residual risks.

The active `Protect main` ruleset requires pull requests and passing `quality`,
`custom-scan`, `supply-chain`, and `build` checks before changes can be merged.
The `attest` job is intentionally not a pull request check; it runs on trusted
pushes to `main` and version tags.

```yaml
# GitHub Actions
- name: Security Scan
  run: |
    pip install -e .
    python -m security_py src/
  # Fails pipeline if CRITICAL violations found (exit code 1)
```

```bash
# Pre-commit hook
#!/bin/bash
python -m security_py . || exit 1
```

### Supply-chain receipts

Trusted `main` and tag builds publish a digest-backed `security-receipt.json`
that records the commit, scanner/rule bundle, SARIF/SBOM digests, built
artifacts, decision, and any time-bound overrides. Verify the receipt and every
recorded digest before trusting the artifacts:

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

See [docs/security-receipts.md](docs/security-receipts.md) for the receipt
schema, tamper model, and GitHub attestation verification commands.

---

## 🤖 AI Integration (Optional)

To enable AI-augmented auditing:

```bash
# Install Ollama
curl -fsSL https://ollama.com/install.sh | sh

# Pull DeepSeek-R1 model
ollama pull deepseek-r1:14b

# Start Ollama server
ollama serve
```

The AI Auditor will automatically detect Ollama and enable hybrid analysis.

---

## 📄 License

MIT License - see LICENSE file for details.

---

*SentinelChain - Hybrid Governance Platform*<br>
*5-Layer Security Mesh with Evidence Chaining and LLM Reasoning*
