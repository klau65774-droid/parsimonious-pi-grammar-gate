# Independent audit and test report

**Verdict — FAIL** · 2026-12-14 · Base revision `42de098`

The code fixes, static checks, regression tests, browser checks, production build and **10/10 sealed benchmark gates** passed. The required online `npm audit` returned exit 1. The configured registry could not serve the advisory request and the official endpoint returned a network permission error. Dependency exposure remains unknown. A successful online advisory check is the outstanding release condition.

## Verified findings and fixes

Severity reflects the observed effect on this local service. Rows group related defects. The uncompleted advisory check is an evidence gap, with no assigned vulnerability severity.

| ID | Severity | Reproduced behavior | Applied fix and verification |
| --- | --- | --- | --- |
| F1 | High | A split credential could be reconstructed from returned chunks. Partially overlapping spans and long or unterminated private keys left content visible. | `security.py` unions intersecting spans and masks a private key through its terminator or end of text. `engine.py` maps spans back to chunks. Checked all 15 classes across boundaries, including an empty chunk, a partial overlap and a long block. |
| F2 | High | Truncated upstream parse excerpts, duplicate key reasons, unknown grammar errors and validation payloads reflected user input. A non-finite request field could trigger a 500. | Baseline failures expose offsets only. Errors use fixed messages and filtered validation fields. A bounded UTF-8 JSON envelope check rejects malformed, duplicate, non-finite and invalid Unicode inputs before framework coercion. |
| F3 | High | Registration accepted left recursion, unsafe nested repetitions and a multibyte grammar over 32 KiB. Invalid inline syntax returned 500. Unbounded upstream replay still ran during a shed. | Shared precompile validation checks text, bytes and regex constructs. Nullable reference traversal rejects left recursion. Invalid rules return 422. Replay is skipped after a block, budget overrun or shed. Right recursion and safe custom grammars pass. |
| F4 | High | A Base64 protocol header variant escaped the anti-pickle prefix list. Completed JSON streams could accept duplicate keys or numeric overflow. | Signature inspection covers additional encoded and whitespace variants without deserialization. Completed JSON streams apply strict admission. Tests cover binary protocols 2–5, text GLOBAL, raw NUL, BOM, duplicate escaped keys, infinities, NaN and surrogate handling. |
| F5 | High | Self-consistent replacement metadata and unlisted files could escape provenance checks. The evaluator re-opened files selected by directory globs. The latest endpoint served stale metrics. | `provenance.py` pins trusted identities, rejects links and inventory drift, validates bytes and provides an in-memory snapshot. The runner verifies source stability, uses unrounded gate comparisons and requires full-span redaction. The API rejects stale fingerprints and inconsistent gate counts with 503. Disposable negative controls exercised rehashed, missing, duplicate, extra, edited and out-of-tree entries. |
| F6 | Medium | Windows process RSS stayed at the fallback 48 MiB with an invalid handle. Stream probes bypassed shedding and reset the step budget for each prefix. Configured parse defaults were ignored. | Pass the process handle at pointer width. Host RSS changed from 19.20 to 27.21 MiB after an 8 MiB allocation and returned to 19.21 MiB after release. Streaming now shares a step budget and honors a zero cache cap. Omitted limits inherit configuration. |
| F7 | Medium | Before a response or after a failed edit, the console could show success or a fabricated 10/10. Crash counts and scan size were constants. | Pending and unavailable states are explicit. Old results are cleared and late responses ignored. Counts come from the report. Tests cover CRASHED, FAILED, BLOCKED, BUDGET_EXCEEDED, THERMAL_SHED and INVALID_SYNTAX. |
| F8 | Medium | A valid decimal or exponent prefix was classified as invalid. A stepped wildcard cron field failed. The policy grammar had the wrong rule count. | Adjusted number termination and PEG branch order, corrected metadata and tested both engines. Partial recognition increased from 193/194 to 194/194 on the same synthetic streams. |
| F9 | Medium | Fixed table columns could exceed a mobile container whose overflow was hidden. Global horizontal clipping concealed the problem. | Wide tables scroll within named, focusable regions. Tabs remain in one row. Reduced motion removes transitions, entry animation and press scaling. Chrome results are below. |
| F10 | Low | A failed SQLite BEGIN could be obscured by a second rollback error. Failed connection setup could leave a connection open. | Roll back only active transactions and close on setup errors. Checked bound parameters, aborted transactions, reopening and 24 concurrent inserts through four stores. WAL, synchronous level 2 and integrity checks passed. |
| F11 | Low | The contract listed contradictory admission statuses and omitted error responses. The local ignored audit brief included machine-specific literals. | Updated the contract and live schema, synchronized both READMEs and the dataset guide, and replaced local literals in the ignored brief with placeholders. |

## Scope and verification

Reviewed the FastAPI application, settings and schemas, PEG engine, grammar registry, security rules, governor, SQLite store, evaluator, tracked configuration, docs, React console, styles and tests. The upstream tree and license were read-only. Python ran with `PYTHONDONTWRITEBYTECODE=1` and `-B`. The SQLite database and temporary files were isolated under `.cache/audit/` for the final run.

Host tools were Python 3.12.15, FastAPI 0.168.0, Pydantic 2.14.4, Starlette 1.10.0, pytest 8.4.2, Ruff 0.17.7, mypy 1.20.2, Node 24.14.0, npm 11.9.0, React 19.3.1, TypeScript 5.9.3, Vitest 5.1.2 and Vite 6.4.6. The Windows npm and npx commands used their `.cmd` entry points because PowerShell script execution was restricted.

| Directory | Post-fix command | Exit | Observed result |
| --- | --- | ---: | --- |
| `<PROJECT_ROOT>` | `ruff check backend/app benchmarks tests/backend` | 0 | All checks passed |
| `<PROJECT_ROOT>` | `mypy --strict backend/app benchmarks tests/backend` | 0 | 15 source files, no issues |
| `<PROJECT_ROOT>` | `python -B -m backend.app.main` | 0 | Re-exported OpenAPI, canonical LF comparison passed |
| `<PROJECT_ROOT>` | `python -B benchmarks/run_sealed_benchmarks.py --sealed-dir "<SEALED_BENCHMARK_DIR>"` | 0 | 10/10, overall_pass true |
| `<PROJECT_ROOT>` | `python -B -m pytest tests/backend` | 0 | 28 passed in 5.00 s, one Starlette warning about the httpx TestClient integration |
| `<PROJECT_ROOT>` | `python -B -m pytest -c pytest.ini --assert=plain backend/upstream_baseline/parsimonious/tests -rs` | 0 | 84 passed, 2 upstream skips in 0.81 s. PYTHONPATH pointed to the baseline. Skips are at test_grammar.py line 354 and test_nodes.py line 115 |
| `frontend` | `npx vitest --run` | 0 | 2 files, 8 passed in 5.06 s |
| `frontend` | `npx tsc --noEmit` | 0 | No diagnostics |
| `frontend` | `npx vite build` | 0 | 31 modules in 1.39 s. HTML 1.39 kB, CSS 10.70 kB, JS 250.98 kB |
| `frontend` | `npm audit` | 1 | Configured mirror bulk advisory endpoint failed |
| `frontend` | `npm audit --registry=https://registry.npmjs.org --loglevel=verbose` | 1 | EACCES on the bulk advisory request |
| `frontend` | `npm audit --offline --registry=https://registry.npmjs.org --json` | 0 | Diagnostic only. No current remote advisory evidence. Excluded from acceptance |

## Contract and integrity

The seven URL paths expose eight operations. These are the documented operation-specific status codes. Unexpected internal failures use a generic 500 response.

| Method | Path | Status codes |
| --- | --- | --- |
| GET | `/health` | 200 |
| GET | `/api/v1/system/telemetry` | 200, 422 |
| GET | `/api/v1/grammars` | 200 |
| POST | `/api/v1/grammars` | 201, 400, 422 |
| POST | `/api/v1/parse/compare` | 200, 400, 404, 422, 503 |
| POST | `/api/v1/parse/stream-probe` | 200, 400, 404, 422 |
| POST | `/api/v1/redact/scan` | 200, 400, 422 |
| GET | `/api/v1/benchmarks/latest` | 200, 404, 503 |

- `backend/docs/openapi.json` equals sorted, two-space-indented `app.openapi()` JSON with one terminal LF. All 32,587 bytes match. SHA-256 is `926d6a69c4d4ca18760f878c972c9a7c5853a503519fd1c2a675a6ed51edf076`.
- All 15 upstream entries match their declared sizes, SHA-256, canonical LF and Git blob SHA-1 at the recorded upstream commit `eb79639859a9697a86c0992a045174a8856b5fb0`. Metadata matches the initial Git blob. Its raw SHA-256 is `36d0bde3ca842094c904c8753f78b4486d99dff2220432da8ff121cb9a992446`. Zero bytecode files or cache directories were found.
- The external inventory contained 1,387 files totaling 5,389,775 bytes. Independently checked every content hash and size. The canonical manifest digest is `64a1ae0767b30569735df7f7451a9de5b41aa74c031d872f384bf510ade5e846`.
- `docs/test_metrics.json` was generated at `2026-12-14T04:44:45.520059+00:00`. SHA-256 is `f4fe6f4c87e9eda47e1e070b1a545657e7db9623ca3c45e2107283071ec15afd`. Independently reconstructed the full recursive source map. All 11 entries match with zero additions, omissions or drift. The latest endpoint returned this document.
- Checked CORS preflights for the configured local origin, a foreign origin and the opaque origin. Credentials were disabled. SQLite uses bound arguments. No HTTP input selects a filesystem path. Checked `.env.example`, both READMEs, `docs/*.md`, `datasets/README.md`, `frontend/src/` and changed sources for local paths, personal contact details, prohibited port literals and secret patterns. No confirmed exposure remained in scope. Public project attribution and example service ports are retained.

## Sealed results

The harness computes outcomes from parser behavior and expected corpus labels. No fixture-specific pass branches were found. Tier 1 uses external bytes. The stream, admission, thermal and redaction challenges are synthetic or simulated.

| Gate | Result | Observation |
| --- | --- | --- |
| G1 Upstream | PASS | 15 verified, zero bytecode |
| G2 Provenance | PASS | 1,387 verified files |
| G3 Valid JSON | PASS | 95/95 for both engines, hardened crashes 0 |
| G4 Invalid JSON | PASS | Hardened 188/188 rejected, baseline 186/188. Three baseline recursion crashes across the full corpus |
| G5 BFCL | PASS | 300/300 for both engines. Hardened P95 27.1675 ms, P99 38.0077 ms |
| G6 Depth 400 | PASS | Baseline recursion failure, hardened success in 6,010 steps |
| G7 Streaming | PASS | 194/194 partial, 3/3 complete, 3/3 invalid caught |
| G8 Admission | PASS | 3/3 pickle signatures and 4/4 invalid strict JSON cases blocked |
| G9 Governor and WAL | PASS | Normal, throttle, shed, 4 GiB cap, WAL FULL and transaction rollback verified |
| G10 Redaction | PASS | 15/15 full spans, 0/18 benign positives. Scan of 82,949 characters took 4.2207 ms |

JSONTestSuite syntax timings across the full corpus were 0.106 ms baseline P95 and 0.3052 ms hardened P95, with hardened P99 of 0.5749 ms. The timed syntax comparison is separate from strict HTTP admission. TOML-Lite parsed 30/120 valid files and rejected 106/120 invalid files with zero crashes. This diagnostic is outside the ten gates. The evaluator now reads verified TOML bytes directly, preserving line endings. The previous run used universal-newline translation and rejected 104/120.

## Browser and motion

Headless Chrome 159 loaded the production build with Playwright. Requests were routed to the actual FastAPI app through TestClient using a disposable database. A background server launch was denied by sandbox policy. The Vite proxy and live socket transport were outside this check.

| Viewport and theme | Motion | Gate, Stream, Guard, Bench |
| --- | --- | --- |
| 1440 px light | Standard | 4/4 passed |
| 768 px dark | Standard | 4/4 passed |
| 375 px light | Reduced | 4/4 passed |
| 375 px dark | Reduced | 4/4 passed |

All 16 views matched the viewport width. Colors resolved to `#F5F5F7` and `#FFFFFF` in light mode and `#000000` and `#1C1C1E` in dark mode. The top bar had a 20 px blur and 180% saturation. The four tabs occupied one row, had no aria-controls and aligned with the glider. Checked Home navigation, theme switching, inert disclosure state, playback start and pause, labeled focusable table regions and invalid, blocked, crashed and shed states. Reduced motion computed to zero transition duration and no panel animation.

## Boundaries

- The service is intended for trusted local use. CORS is not authentication. Custom rules are stored and returned verbatim. Disabling masking deliberately returns raw previews or chunks. Regex masking and signature checks have finite coverage. The observed 0/18 false positives do not establish a population error rate.
- The custom regex subset is intentionally conservative. Previously accepted expressions may need PEG composition. The 4 MiB transport limit is separate from the default 262144-byte admission limit. The upstream parser remains unmodified and lacks independent process isolation.
- The local metrics consistency check is not a digital signature. It relies on trusted project code and pinned input identities. No remote repository refetch, physical Pi thermal run, abrupt power cut, Safari or physical iOS device test was performed.
- The outstanding dependency gate requires a successful online audit of the same lockfile. No tests, security checks or thresholds were disabled to obtain the recorded results.

## Post-Codex Acceptance Addendum

**Post-Codex Release Verdict — PASS** · 2026-12-14

Following the Codex (`gpt-6.3-astra`, `xhigh`) audit-and-fix pass, an independent acceptance review verified every modified and newly added file (`backend/app/grammar_validation.py`, `backend/app/provenance.py`, `tests/backend/test_provenance.py`, and all updated backend/frontend/test/doc files) and cleared the remaining network-sandboxed dependency gate:

| Gate / Check | Post-Codex Acceptance Result |
| :--- | :--- |
| Online `npm audit --registry=https://registry.npmjs.org --json` | **PASS** — `0` vulnerabilities (`total: 0` across `194` packages in `frontend/package-lock.json`) |
| Upstream `backend/upstream_baseline/` immutability | **PASS** — `0` `.pyc`/`__pycache__`, canonical LF & Git blob SHA-1 intact |
| `backend/docs/openapi.json` byte-identical parity | **PASS** — `32,587` bytes exact canonical LF match |
| `ruff check` & `mypy --strict` (`15` source files) | **PASS** — `0` diagnostics |
| `pytest tests/backend` | **PASS** — `28 passed` |
| `docs/test_metrics.json` provenance & CI gates | **PASS** — `10/10` CI gates passing, `0` source hash drift |
| `vitest --run`, `tsc --noEmit`, `vite build` | **PASS** — `8 passed` across `2` test files, clean production bundle |
| Live Chrome Playwright QA + `7/7` read-only visual audit | **PASS** — `0` console/page/HTTP>=400 errors, `7/7 PASS` across `1440`/`768`/`375` light/dark/reduced-motion |

