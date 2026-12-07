# Phase 2 Detection Quality & Offline Benchmark Results

> [!IMPORTANT]
> **Synthetic-Corpus Caveat:** All benchmark metrics below apply **strictly to the 22 hand-authored synthetic samples** in `tests/fixtures/adversarial/v1/`. They provide repeatable regression checks for known patterns and must **not** be interpreted as production accuracy, zero false-negative coverage, or real-world detection effectiveness. Scan durations are environment-dependent.

## Recorded Offline Corpus Benchmark (`v1.0.0`)

Generated from commit `6ea6130` (`phase2/adversarial-corpus`) via:

```powershell
uv run --locked python scripts/benchmark_adversarial_corpus.py --iterations 10 --output tests/fixtures/adversarial/v1/benchmark.json
```

Committed report: `tests/fixtures/adversarial/v1/benchmark.json` (generated `2026-12-07T22:02:24.354088Z` on Windows 11, Python `3.13.7`).

| Metric | Value | Notes |
|---|---:|---|
| Corpus version | `1.0.0` | 11 synthetic malicious + 11 synthetic benign samples |
| Measured scans | `220` | 10 measured iterations per case (+ 1 warmup scan) |
| Expectation mismatches | `0` | Rule ID, severity, line, and block decision matched all 22 cases |
| True positives / False negatives | `11` / `0` | Evaluated on synthetic `v1` manifest intent |
| True negatives / False positives | `11` / `0` | Evaluated on synthetic `v1` manifest intent |
| Sample-level precision / recall | `1.0` / `1.0` | Synthetic `v1` fixtures only |
| False-positive rate | `0.0` | Synthetic `v1` fixtures only |
| Block-decision accuracy | `1.0` | Synthetic `v1` fixtures only |
| Median scan duration | `0.699401 ms` | Environment-dependent |
| AI auditor enabled | `false` | Offline deterministic + AST run |
| Persistence enabled | `false` | In-memory offline benchmark |
| LLM disagreement rate | `null` | Not measured; AI auditor disabled |

## Latest Offline Validation Checks

- **Offline CI pytest subset (`pytest tests -q --ignore=tests/test_vulnerability.py` with the 5 Ollama/DeepSeek-R1 logic-bomb tests deselected):** `272 passed, 5 deselected`, measured line+branch coverage `70.85%` (configured minimum: `49.0%`).
- **Property-based resilience suite (`tests/test_property_based_security.py`):** Hypothesis coverage across Python AST parsing resilience, shell tokenization/guardrails, SARIF 2.1.0 serialization, and SOC Ledger provenance tamper detection.
- **Static checks:** `ruff check .` passed; `ruff format --check .` passed (`106` files); `mypy src` passed (`18` source files, strict mode).
- **Scanner self-scan (`security-validator --format sarif --exclude demo.py --exclude core/ai_auditor.py --exclude core/debugger.py src/security_py`):** exit code `0`, `0` SARIF findings across `15` scanned files.

## Phase 2 Supported Behavior

All supported capabilities below have paired positive (malicious) and negative (benign) offline regression tests:

1. **Scope-aware AST taint tracking** (`tests/test_taint_function_scopes.py`):
   - Taint propagation through positional and keyword function arguments, return values to caller sinks, nested functions/closures, and control-flow-sensitive function alias reassignments.
   - Local variable shadowing does not inherit module-level taint.
2. **Single-file import aliases & attribute propagation** (`tests/test_taint_imports_and_attributes.py`):
   - Single-file `import ... as ...` and `from ... import ... as ...` aliases for recognized taint sources and sinks (`os.getenv`, `os.environ`, `logging.*`, `subprocess.*`, `requests.*`, `httpx.*`, `print`).
   - Object-attribute assignment, read, and mutation propagation (`obj.secret`, `self.token`), plus safe sibling attributes/shadowed aliases verified negative.
3. **Context-checked sanitizer modeling** (`tests/test_taint_sanitizers.py`):
   - Recognized sanitizers apply only to valid `(source_type, sink_type)` contexts defined in `TaintVisitor`:
     - `shlex.quote`: `USER_INPUT` / `FILE` sources toward `SUBPROCESS` sinks.
     - `urllib.parse.quote`, `urllib.parse.quote_plus`: `USER_INPUT` / `FILE` sources toward `EXTERNAL_API` sinks.
     - `html.escape`: `USER_INPUT` / `FILE` sources toward `API_RESPONSE` sinks.
     - Strong hashes (`hashlib.sha256`, `sha384`, `sha512`, `blake2b`, `blake2s`, `scrypt`, and `hashlib.pbkdf2_hmac`, `hmac.new`, `hmac.HMAC`, `hmac.digest` using a strong hash algorithm): valid toward `CONSOLE`, `LOG_FILE`, `EXTERNAL_API`, `SUBPROCESS`, and `API_RESPONSE` sinks.
   - Unrecognized sanitizers, weak hashes (e.g., MD5/SHA1), and misapplied contexts (such as `shlex.quote` on secret assignments or `html.escape` into `SUBPROCESS`) do not suppress findings.
4. **Control-flow paths** (`tests/test_taint_control_flow.py`):
   - Branch joins (`if`/`else`), flow-sensitive alias updates across branches, dead code after unconditional `return`/`raise`, bounded loop passes (including zero-iteration bypass preservation), `try`/`except`/`finally`, and `with` context managers.
5. **Finding deduplication & time-bound suppressions** (`tests/test_deduplication_and_suppressions.py`, `src/security_py/core/suppressions.py`):
   - `TaintVisitor` deduplicates repeated aliased variables or repeated f-string expressions carrying the same `(source.line, source.name)` into the same `(sink.line, sink.col, sink.sink_type)` call, while preserving distinct sources and distinct sinks on the same line.
   - `deduplicate_violations` collapses duplicate findings matching `(rule_id, normalized_file, line, sink/sources)` while keeping the highest severity and preserving distinct rules on the same line.
   - `Suppression` entries require explicit `rule_id` (wildcards rejected), scoped `file_pattern` (repo-wide catch-alls such as `*` or `**/*` rejected), non-blank `owner` and `reason`, UTC ISO-8601 `expires_at`, and non-placeholder `ticket`/`reference` (plus optional positive `line`).
   - Strict loading (`ValidatorConfig.suppressions_path` and CLI `--suppressions`) fails closed on incomplete or malformed entries; expired entries (`expires_at <= now`) never suppress findings and are surfaced in `EnhancedValidationResult.expired_suppressions` and JSON output.

## Known Limitations & Out-of-Scope Behavior

- **Static single-file scope:** Inter-procedural calls across user-defined modules are not resolved beyond single-file imports of recognized sources/sinks/sanitizers.
- **Conservative path sensitivity:** Loop condition satisfiability (e.g., `while False:`) and `break`/`continue` early exits are not pruned; exception handlers conservatively assume any statement in `try` may raise to `except` without filtering by exception type.
- **Unmodeled dynamic constructs:** Dynamic dispatch, arbitrary decorators, dynamic attribute reflection (`getattr`/`setattr`), and complex `*args`/`**kwargs` forwarding are not generally modeled.
- **Offline AI auditor exclusion:** Layer 4 (DeepSeek-R1 via Ollama) is disabled by default and excluded from this offline benchmark (`llm_disagreement_rate: null`); LLM disagreement and privacy/budget behavior require a separate online evaluation.
- **Synthetic corpus scope:** The `v1` corpus tests specific regression cases rather than real-world prevalence or adversarial robustness against novel obfuscation techniques.
