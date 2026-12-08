# Adversarial corpus v1

This directory contains synthetic Python source samples used as **scan input**.
The tests read each file as text; they never import or execute the samples.
Credential-looking values are test placeholders, not real secrets.

`manifest.json` is the source of truth for each case's category, intent, path,
scanner layers, expected rule IDs, severities, lines, and blocking decision.
The `schema_version` describes the manifest shape; `corpus_version` versions
the sample set and its expected results.

Each category has a malicious and a benign sample. Cases select the offline
deterministic or semantic layer explicitly. The AI auditor is disabled so the
results are reproducible without Ollama or a model download. Some categories,
such as logic bombs and agent-tool abuse, currently exercise deterministic
indicators rather than claiming broad behavioral detection.

When changing a sample or its expected result, review the security intent and
update the corpus version when the change alters the benchmark baseline. Run
the focused suite with:

```powershell
uv run --locked pytest tests/test_adversarial_corpus.py -q
```

Run the property-based parser, SARIF, and ledger resilience checks with:

```powershell
uv run --locked pytest tests/test_property_based_security.py -q
```

Generate a local benchmark report with:

```powershell
uv run --locked python scripts/benchmark_adversarial_corpus.py --iterations 10 --output tests/fixtures/adversarial/v1/benchmark.json
```

The report includes case-level expectation matches, sample-level precision,
recall, false-positive rate, block-decision accuracy, and median scanner time.
Precision and recall treat `intent` as ground truth and any finding as a
detection; exact rule, severity, line, and block behavior are checked separately.
The benchmark fails when a case differs from its manifest. Scan timings are
environment-dependent, so compare them only between reports with comparable
runtime environments. LLM disagreement is reported as unavailable, not zero.
