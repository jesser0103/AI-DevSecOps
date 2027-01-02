# 🛡️ SentinelChain Python Security Validator

A native Python 3.12+ implementation of the SentinelChain 5-layer security mesh.

## Features

- **Layer 1: Deterministic** - High-speed pattern matching using compiled regex (OWASP LLM Top 10)
- **Layer 2: Semantic** - AST-based taint analysis using Python's `ast` module
- **Layer 3: Operational** - Shell command protection using `shlex` and `subprocess`
- **Layer 4: AI Auditor** - LLM reasoning (DeepSeek-R1 via Ollama) with Pydantic guardrails
- **Layer 5: Persistence** - SQLite SOC Ledger with cryptographic provenance chain
- **Shared service** - Optional FastAPI + PostgreSQL API/worker with tenant RBAC, queue recovery, and digest-backed evidence

## Installation

```bash
# Reproducible install with locked SHA-256 hashes (recommended)
uv sync --extra dev --extra service --locked

# Or editable install with pip
pip install -e ".[dev,service]"
```

## Quick Start

```python
from security_py import SecurityValidator

# Create validator
validator = SecurityValidator()

# Validate a file (exits with code 1 on CRITICAL)
result = validator.validate_file("app.py")

# Validate a directory
result = validator.validate_directory("src/")

# Check results
if result.has_critical:
    print("CRITICAL violations found!")
print(f"Security Score: {validator.get_security_score(result)}/100")
```

## CLI Usage

```bash
# Scan a file
python -m security_py app.py

# Scan a directory
python -m security_py src/

# Emit SARIF 2.1.0 for CI/code-scanning integrations
python -m security_py --format sarif src/ > security-results.sarif

# Exclude intentional example files from a directory scan
python -m security_py --format sarif --exclude demo.py src/

# JSON is the default output format
python -m security_py --format json src/

# Advisory mode (warn but don't exit)
python -m security_py --mode ADVISORY src/

# Don't exit on critical
python -m security_py --no-exit src/
```

## Shared Service (Phase 4)

```bash
# Configure PostgreSQL, JWT_SECRET and SCAN_ROOT first
export SECURITY_SERVICE_DATABASE_URL=postgresql+asyncpg://aida:aida-test@127.0.0.1:5432/aida
export SECURITY_SERVICE_JWT_SECRET="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')"
export SECURITY_SERVICE_SCAN_ROOT=/srv/checkouts
export SECURITY_SERVICE_ARTIFACT_ROOT=/srv/aida-artifacts
export SECURITY_SERVICE_WORKSPACE_ROOT=/srv/aida-workspaces

security-admin init-db
security-admin create-tenant --slug acme --name "Acme" --admin-subject alice
security-service --port 8080
security-worker
```

The API serves OpenAPI at `/docs`, tenant JSON under `/api/v1`, and a dashboard at
`/dashboard/{tenant}`. Repositories can be registered with a local `source_path`
or a `clone_url`; set `SANDBOX_BACKEND=docker` with a pinned `SANDBOX_IMAGE` for
untrusted checkouts. Scan requests may report model metadata, or set
`LLM_ENABLED=true` to run Layer 4 locally and record model digests for drift.
Administrators can manage members through the API or the dashboard; the last
administrator cannot be removed or demoted. See
[`docs/phase4-service.md`](../../docs/phase4-service.md) for authentication,
RBAC, queue semantics, evidence verification, and telemetry redaction.

## Architecture

```
security_py/
├── __init__.py           # Package exports
├── __main__.py           # CLI entry point
├── demo.py               # Demo script
├── core/
│   ├── scan_engine.py    # Layer 1: Pattern matching
│   ├── taint_visitor.py  # Layer 2: AST taint analysis
│   ├── shell_guard.py    # Layer 3: Shell protection
│   ├── ai_auditor.py     # Layer 4: LLM + Pydantic guardrails
│   ├── soc_ledger.py     # Layer 5: SQLite persistence
│   ├── suppressions.py   # Finding deduplication & time-bound suppressions
│   ├── observability.py  # CLI Dashboard
│   ├── debugger.py       # Debugging utilities
│   └── security_validator.py  # Orchestrator
├── receipts/             # Supply-chain receipt creation + verification
├── reporters/
│   └── sarif.py          # SARIF 2.1.0 exporter
├── types/
│   └── violations.py     # Data structures
└── policies/
    └── allow_list.json   # Shell command allow list
```

## Running Tests

```bash
# Run all tests
pytest tests/adversarial_suite.py -v

# Run with coverage
pytest tests/adversarial_suite.py --cov=security_py --cov-report=html

# Run specific test class
pytest tests/adversarial_suite.py::TestSemanticLayer -v
```

## OWASP LLM Patterns Detected

| Pattern ID | Category | Severity | Description |
|------------|----------|----------|-------------|
| LLM01-001 | Prompt Injection | HIGH | Unsanitized input in prompts |
| LLM06-001 | Sensitive Info | CRITICAL | Hardcoded secrets |
| LLM06-002 | Sensitive Info | CRITICAL | API key patterns (sk-, ghp_, etc.) |
| LLM02-001 | Insecure Output | CRITICAL | eval() usage |
| CMD-001 | Command Injection | CRITICAL | os.system() usage |
| CMD-002 | Command Injection | CRITICAL | shell=True usage |

## Exit Codes

- `0` - No violations or only LOW/MEDIUM
- `1` - CRITICAL violations found (configurable)

## License

MIT
