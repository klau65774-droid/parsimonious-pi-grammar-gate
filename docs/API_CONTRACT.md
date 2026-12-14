# API Contract — parsimonious-pi-grammar-gate

## 1. Architecture & Ports
- Backend Base URL: `http://127.0.0.1:8000`
- Frontend Dev URL: `http://127.0.0.1:5173` (proxy `/api` -> `http://127.0.0.1:8000`)
- OpenAPI Schema Export: `backend/docs/openapi.json`
- Health Check: `GET /health` -> `200 OK` `{"status": "ok", "engine": "parsimonious-pi-grammar-gate", "upstream_version": "0.11.0"}`
- Total FastAPI Routes: **8**

## 2. Endpoints

### 2.1 `GET /health`
- **Response `200 OK`**:
  ```json
  {
    "status": "ok",
    "engine": "parsimonious-pi-grammar-gate",
    "upstream_version": "0.11.0"
  }
  ```

### 2.2 `GET /api/v1/system/telemetry`
- Optional simulation parameters are `simulated_temp_c` (0–125) and `simulated_rss_mb` (1–16384). Omit either to use the corresponding host reading.
- **Response `200 OK`**:
  - `hardware_target`: `"Raspberry Pi 4B (4 GB RAM, Cortex-A72 ARM64)"`
  - `ram_cap_mb`: `4096`
  - `rss_budget_mb`: `512`
  - `current_rss_mb`: `float`
  - `temperature_c`: `float`
  - `thermal_state`: `"NORMAL" | "THROTTLED" | "SHED"` (throttle at 75°C or 512 MiB RSS, shed at 80°C or 4096 MiB RSS by default)
  - `packrat_cache_cap`: `int` (scales down automatically when `THROTTLED`)
  - `sqlite_wal_status`: `{"journal_mode": "wal", "synchronous": 2, "integrity": "ok", "grammars_count": int, "audit_events_count": int}`
  - `upstream_baseline_verified`: `bool`
  - `upstream_commit_sha`: `string`

### 2.3 `GET /api/v1/grammars`
- **Response `200 OK`**:
  ```json
  {
    "grammars": [
      {
        "name": "json_tool_call",
        "title": "JSON Tool-Call AST",
        "category": "builtin",
        "description": "...",
        "rules_text": "...",
        "default_rule": "value",
        "rule_count": 9,
        "sha256": "..."
      }
    ]
  }
  ```

### 2.4 `POST /api/v1/grammars`
- **Request JSON**:
  ```json
  {
    "name": "sensor_frame",
    "title": "Edge Sensor Frame",
    "description": "Compact IoT telemetry frame grammar",
    "rules_text": "frame = key \"=\" val\nkey = ~r\"[a-z_]+\"\nval = ~r\"[0-9.]+\""
  }
  ```
- Names must match `^[a-z][a-z0-9_]{1,63}$`. Titles accept 2–120 characters, descriptions 2–400. Each needs at least two characters after trimming. Builtins cannot be overwritten (400).
- Registration and inline rules share the 32 KiB UTF-8 limit. Registration requires at least three characters. Malformed text, byte strings, left recursion and unsafe regexes return 422. Custom regexes allow flat alternatives, literals, character classes and one variable repetition per branch. Groups, backreferences, context-dependent boundary escapes and verbose mode are excluded. Use PEG sequences for more complex matches. Regexes are limited to 1024 characters and individual repeat bounds to 1024. Explicit PEG repetition bounds are limited to 50000. Builtin grammars are trusted by exact rule text.
- **Response `201 Created`**: Returns the stored `GrammarRecord` persisted in SQLite WAL (`synchronous=FULL`).

### 2.5 `POST /api/v1/parse/compare`
- A non-null `custom_rules` overrides the named grammar and returns `custom_inline`. Unknown names return 404. The default is `json_tool_call`.
- The payload is a string of up to 262144 characters. The separate UTF-8 byte limit, anti-pickle checks and strict JSON admission for `json_tool_call` produce structured `BLOCKED` outcomes. Strict JSON rejects duplicate keys, a leading BOM, raw NUL, unpaired surrogates and non-finite numbers.
- A shed response is HTTP 200 with `hardened.status = "THERMAL_SHED"` by default. Set `enforce_http_503` to true for HTTP 503 with a string `detail`. The upstream replay is `SKIPPED` when disabled, blocked, shed or over budget. An eligible replay uses the unmodified upstream parser.
- Explicit ranges are 4–1024 for depth, 100–2000000 for steps, 50–500000 for nodes, and 0.001–2 seconds for regex timeouts. Omitted budgets use runtime settings. Simulation ranges match telemetry.
- Turning off `redact_secrets` exposes raw preview or chunk text to the caller. Error messages omit input excerpts regardless of this flag.
- **Request JSON**:
  ```json
  {
    "grammar_name": "json_tool_call",
    "custom_rules": null,
    "payload": "{\"tool\": \"read_gpio\", \"args\": {\"pin\": 17}}",
    "run_baseline": true,
    "strict_rfc8259": true,
    "redact_secrets": true,
    "max_depth": 128,
    "max_steps": 250000,
    "max_nodes": 50000,
    "regex_timeout_s": 0.05,
    "simulated_temp_c": null,
    "simulated_rss_mb": null,
    "enforce_http_503": false
  }
  ```
- **Response `200 OK`**:
  - `request_id`: `string`
  - `grammar_name`: `string`
  - `admission`: `{"anti_pickle_passed": bool, "rfc8259_passed": bool | null, "reasons": [string]}`
  - `redaction`: `{"redacted_count": int, "matched_classes": [string], "redacted_preview": string}`
  - `baseline`: `{"executed": bool, "status": "PASSED" | "FAILED" | "CRASHED" | "SKIPPED", "error_type": string | null, "error_message": string | null, "duration_ms": float, "node_count": int | null}`
  - `hardened`: `{"status": "PASSED" | "FAILED" | "BLOCKED" | "BUDGET_EXCEEDED" | "THERMAL_SHED", "error_type": string | null, "error_message": string | null, "duration_ms": float, "steps_used": int, "max_depth_reached": int, "node_count": int, "cache_hits": int, "cache_misses": int, "thermal_state": string}`

### 2.6 `POST /api/v1/parse/stream-probe`
- Accepts 1–512 string chunks. Grammar selection, depth and step ranges match compare. The step budget covers all prefixes in the request. Byte limits and load shedding also stop the stream with `BUDGET_EXCEEDED`.
- Completed JSON values must pass strict admission. Redaction spans are computed across chunk boundaries. Offsets count original characters.
- **Request JSON**:
  ```json
  {
    "grammar_name": "json_tool_call",
    "custom_rules": null,
    "chunks": ["{\"tool\":", " \"read_gpio\",", " \"args\": {\"pin\": 17"],
    "max_depth": 128,
    "max_steps": 250000,
    "redact_secrets": true
  }
  ```
- **Response `200 OK`**:
  - `grammar_name`: `string`
  - `final_state`: `"COMPLETE" | "PARTIAL_VALID" | "INVALID_SYNTAX" | "BUDGET_EXCEEDED"`
  - `redacted_count`: `int`
  - `steps`: `[{"step_index": int, "chunk": string, "cumulative_chars": int, "state": string, "furthest_pos": int, "expected_rules": [string], "duration_ms": float}]`

### 2.7 `POST /api/v1/redact/scan`
- Standalone 15-class OOD secret redaction and admission check for up to 262144 characters. A size violation appears in `admission_reasons` independently of `anti_pickle_passed`. Offsets are half-open character ranges.
- **Request JSON**: `{"text": "...", "check_rfc8259": false}`
- **Response `200 OK`**:
  ```json
  {
    "redacted_text": "...",
    "redacted_count": 1,
    "matched_classes": ["github_pat"],
    "spans": [{"rule": "github_pat", "start": 10, "end": 50}],
    "anti_pickle_passed": true,
    "rfc8259_passed": null,
    "admission_reasons": [],
    "scan_duration_ms": 0.42
  }
  ```

### 2.8 `GET /api/v1/benchmarks/latest`
- **Response `200 OK`**: Returns the verified `docs/test_metrics.json` document (with provenance hashes, 3-tier benchmark metrics, and 10/10 CI gate verdicts), or `404 Not Found` (`{"detail": "Sealed benchmark report not generated yet"}`) if absent. The server returns 503 with `{"detail":"Unverified benchmark report"}` for undecodable reports, mismatched provenance or inconsistent gate totals. This is a local consistency check. It does not re-run the sealed evaluation on GET.

## 3. Error Payload Standard
- POST requests use UTF-8 JSON. Malformed or ambiguous envelopes, bodies larger than 4 MiB and scan timeouts return HTTP 400 with a string `detail`. This envelope cap accommodates escaped payloads and does not replace the payload byte limit.
- HTTP 422 uses `{"detail":[{"loc":["body","field"],"type":"value_error","msg":"Invalid request field"}]}`. Field locations and types vary. Raw input and exception context are omitted.
- HTTP 400, 404 and 503 service errors use a string `detail`. Unexpected errors return HTTP 500 with `{"detail":"Internal server error"}`.
- CORS allows configured explicit origins and GET/POST with Content-Type. Wildcard and opaque origins are excluded. Credentials are disabled.

## 4. Environment Variables (`.env.example`)
- `PI_GATE_HOST` (`127.0.0.1`)
- `PI_GATE_PORT` (`8000`)
- `PI_GATE_DB_PATH` (`data/pi_grammar_gate.sqlite3`)
- `PI_GATE_MAX_RAM_MB` (`4096`)
- `PI_GATE_RSS_BUDGET_MB` (`512`)
- `PI_GATE_THERMAL_THROTTLE_C` (`75.0`)
- `PI_GATE_THERMAL_SHED_C` (`80.0`)
- `PI_GATE_MAX_INPUT_BYTES` (`262144`)
- `PI_GATE_MAX_DEPTH` (`128`)
- `PI_GATE_MAX_STEPS` (`250000`)
- `PI_GATE_MAX_NODES` (`50000`)
- `PI_GATE_REGEX_TIMEOUT_S` (`0.05`)
- `PI_GATE_CORS_ORIGINS` (`http://127.0.0.1:5173,http://localhost:5173`)
