# parsimonious-pi-grammar-gate

[English](README.md) · [简体中文](README.zh.md) · [Usage Guide](docs/USAGE_GUIDE.md) · [API Contract](docs/API_CONTRACT.md) · [Datasets](datasets/README.md) · [Topic Proposal](docs/01_TOPIC_PROPOSAL.md) · [Audit Report](docs/AUDIT_AND_TEST_REPORT.md)

**Hardened CPU-local PEG Grammar Gate, Constrained SLM Tool-Call & Streaming Prefix Verifier, and Apple HIG Forensic Console for Raspberry Pi 4B (4 GB RAM, Cortex-A72 ARM64)** — built atop unmodified [`erikrose/parsimonious`](https://github.com/erikrose/parsimonious) v0.11.0 (`commit eb79639859a9`, MIT License).

```mermaid
flowchart LR
    In["Payload / SLM Token Stream"] --> Adm["1. Admission Firewall<br/>Anti-Pickle + Strict RFC-8259"]
    Adm --> Red["2. 15-Class OOD Redactor<br/>Full-Span Secret Masking"]
    Red --> Gov["3. Pi 4B Governor<br/>4 GB RAM + 75C/80C Thermal Guard"]
    Gov --> VM["4. Iterative PEG VM<br/>Explicit Stack + Bounded LRU + Regex Timeout"]
    Gov -.-> Base["Unmodified Upstream Baseline<br/>Side-by-Side Replay"]
    VM --> WAL["5. SQLite WAL Store<br/>journal_mode=WAL, synchronous=FULL"]
```

---

## Verified 3-Tier Sealed Benchmark Results (`10/10` CI Gates Passing)

Evaluated strictly outside the repository across `1,387` SHA-256-verified external dataset files (`nst/JSONTestSuite` MIT, `toml-lang/toml-test` MIT, and `ShishirPatil/gorilla` BFCL v4 Apache-2.0). Full machine-readable provenance and `evaluated_source_hashes` are recorded in [docs/test_metrics.json](docs/test_metrics.json).

Timings come from a host CPU. Thermal and memory thresholds used simulated inputs. No physical Pi was measured. JSONTestSuite timings cover the entire syntax corpus. TOML-Lite supports a subset of TOML.

| Tier | Benchmark / Check | Unmodified Upstream (`parsimonious`) | Hardened Pi Gate | Key Finding |
| :--- | :--- | :--- | :--- | :--- |
| **Tier 1** | `nst/JSONTestSuite` Valid (`n=95`) | `95/95` (`0.106 ms` P95) | **`95/95` (`100.00%`)**, `0` crashes (`0.3052 ms` P95, `0.5749 ms` P99) | Zero syntax regression across all valid RFC-8259 edge cases |
| **Tier 1** | `nst/JSONTestSuite` Invalid (`n=188`) | `186/188` (`3` `RecursionError` crashes) | **`188/188` (`100.00%`)**, **`0` crashes** | Eliminates all 3 upstream recursion crashes on adversarial JSON |
| **Tier 1** | `ShishirPatil/gorilla` BFCL v4 (`n=300`) | `300/300` | **`300/300` (`100.00%`)** (`27.1675 ms` P95) | Full compatibility with real LLM function-calling schemas |
| **Tier 1** | `toml-lang/toml-test` (`120` valid / `120` invalid) | — | `30/120` flat-DSL valid, `106/120` invalid rejected, `0` crashes | Safe flat key-value DSL screening with zero crashes |
| **Tier 2** | Deep Nesting (`depth=400` array) | **`CRASHED`** (`RecursionError`) | **`PASSED`** (`6,010` iterative steps, `0` stack recursion) | Explicit-stack VM replaces Python call-stack recursion |
| **Tier 2** | Synthetic token-by-token stream probe | Not measured | **`194/194` (`100.00%`)** partial prefix, **`3/3`** complete, **`3/3`** invalid caught | Distinguishes `PARTIAL_VALID` from `INVALID_SYNTAX` mid-stream |
| **Tier 2** | Anti-Pickle & Strict RFC-8259 Firewall | No admission guard | **`3/3`** pickle blocked, **`4/4`** `NaN`/dup-key/BOM blocked | Rejects the listed signatures without deserializing inputs |
| **Tier 2** | Pi 4B 4 GB / 75°C / 80°C Guard & WAL | None | **`NORMAL` / `THROTTLED` / `SHED`** + WAL `synchronous=FULL` `ok` | Scales cache at `75°C`, sheds at `80°C` / `4096 MB`, rollback safe |
| **Tier 3** | 15-Class OOD Redaction & Benign Decoys | Unredacted `ParseError` snippets | **`15/15` (`100.0%`)** full-span recall, **`0/18` (`0.0%`)** benign FPR (`4.2207 ms` / `82,949` chars) | Zero false positives on UUID4, SHA-256, ISO dates, and `Bearer` prose |

---

## Live Console Screenshots (Apple macOS Sequoia / iOS 18 HIG)

| Desktop Light — Differential Gate Lab | Desktop Dark — Apple Dark Elevated Surfaces |
| :---: | :---: |
| ![Desktop Light Gate](docs/screenshots/01_desktop_light_gate.png) | ![Desktop Dark Gate](docs/screenshots/02_desktop_dark_gate.png) |

| SLM Stream Probe (`PARTIAL_VALID` -> `COMPLETE`) | 15-Class Guard & SQLite WAL Registry |
| :---: | :---: |
| ![Stream Probe](docs/screenshots/03_desktop_light_stream.png) | ![Guard and Registry](docs/screenshots/04_desktop_light_guard.png) |

| 3-Tier Benchmarks & 10/10 CI Gates | Tablet `768px` & Mobile `375px` Responsive |
| :---: | :---: |
| ![Benchmarks](docs/screenshots/05_desktop_light_bench.png) | ![Tablet 768px](docs/screenshots/06_tablet_768_light.png) ![Mobile 375px](docs/screenshots/07_mobile_375_dark.png) |

---

## FastAPI 8-Route API Summary

See [docs/API_CONTRACT.md](docs/API_CONTRACT.md) and byte-identical [backend/docs/openapi.json](backend/docs/openapi.json).

| Method & Path | Purpose |
| :--- | :--- |
| `GET /health` | Service readiness & pinned upstream version (`0.11.0`) |
| `GET /api/v1/system/telemetry` | Pi 4B 4 GB RAM, `75°C`/`80°C` thermal state, SQLite WAL status, baseline verification |
| `GET /api/v1/grammars` | List built-in & SQLite-persisted custom PEG grammars |
| `POST /api/v1/grammars` | Validate and persist a custom PEG grammar (`synchronous=FULL`) |
| `POST /api/v1/parse/compare` | Side-by-side unmodified upstream vs hardened PEG parse + admission + redaction |
| `POST /api/v1/parse/stream-probe` | Token-by-token SLM prefix validity (`PARTIAL_VALID` / `COMPLETE` / `INVALID_SYNTAX`) |
| `POST /api/v1/redact/scan` | Standalone 15-class OOD credential redaction & anti-pickle/RFC-8259 check |
| `GET /api/v1/benchmarks/latest` | Serve verified 3-tier `docs/test_metrics.json` report |

---

## 3-Step Quickstart (100% CPU-Local)

1. **Install & start FastAPI backend (`:8000`)**:
   ```bash
   uv venv .venv --python 3.12
   uv pip install --python .venv/Scripts/python.exe -e .
   python -B -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000
   ```
2. **Build & preview Apple HIG React 19 console (`:5173`)**:
   ```bash
   cd frontend
   npm install
   npm run build
   npx vite preview --host 127.0.0.1 --port 5173
   ```
3. **Run static, unit, contract, and sealed benchmark gates**:
   ```bash
   ruff check backend/app benchmarks tests/backend
   mypy --strict backend/app benchmarks tests/backend
   python -B benchmarks/run_sealed_benchmarks.py --sealed-dir "<SEALED_BENCHMARK_DIR>"
   python -B -m pytest tests/backend
   cd frontend && npx vitest --run && npx tsc --noEmit && npx vite build && npm audit
   ```

---

## License & Upstream Attribution

- Built atop unmodified [`erikrose/parsimonious`](https://github.com/erikrose/parsimonious) (`commit eb79639859a9697a86c0992a045174a8856b5fb0`, MIT License). Original upstream copyright is preserved verbatim in [LICENSE](LICENSE) and `backend/upstream_baseline/LICENSE`.
- External benchmark datasets follow their respective MIT (`nst/JSONTestSuite`, `toml-lang/toml-test`) and Apache-2.0 (`ShishirPatil/gorilla` BFCL) licenses; see [datasets/README.md](datasets/README.md).
