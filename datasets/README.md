# Sealed External Datasets & Provenance

All external evaluation corpora are stored strictly outside this repository inside `<SEALED_BENCHMARK_DIR>/` and verified at runtime against `MANIFEST.json` (total `1,387` files, `5,389,775` bytes, `manifest_sha256: 64a1ae0767b30569735df7f7451a9de5b41aa74c031d872f384bf510ade5e846`).

## External Permissive Sources

| Corpus | Upstream Source | License | Role in 3-Tier Benchmarks |
| :--- | :--- | :--- | :--- |
| **JSONTestSuite** | `https://github.com/nst/JSONTestSuite` | MIT | Tier 1 valid JSON recall (`95` `y_*.json`) & invalid/crash rejection (`188` `n_*.json`) |
| **TOML Test Suite** | `https://github.com/toml-lang/toml-test` | MIT | Tier 1 edge configuration DSL (`120` valid + `120` invalid `.toml` files) |
| **BFCL v4 Tool Calls** | `https://github.com/ShishirPatil/gorilla` | Apache-2.0 | Tier 1 structured LLM function-calling payloads (`300` records) |

## Non-Blind Smoke Sample

`datasets/sample/smoke_payloads.jsonl` contains 4 tiny synthetic smoke payloads strictly separate from the sealed external corpora for quick local sanity checks.

## Reproducing Sealed Benchmarks Locally

1. Use the pinned external snapshot with all three corpora in `<SEALED_BENCHMARK_DIR>`.
2. Preserve its original `MANIFEST.json`. A new snapshot requires a separate review and pin update. The runner rejects additional, missing, linked or modified files and consumes only verified bytes. Tier 2 uses generated stress inputs and synthetic tool calls.
3. Run:
   ```bash
   python -B benchmarks/run_sealed_benchmarks.py --sealed-dir "<SEALED_BENCHMARK_DIR>"
   ```
4. The script verifies `backend/upstream_baseline/UPSTREAM_META.json` (`0` `.pyc`), verifies `MANIFEST.json`, hashes `backend/app/**/*.py`, executes all 3 tiers, and writes clean metrics to `docs/test_metrics.json`.
