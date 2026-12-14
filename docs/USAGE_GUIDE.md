# Usage & Deployment Guide — `parsimonious-pi-grammar-gate`

## 1. Architecture Overview

`parsimonious-pi-grammar-gate` wraps the unmodified `erikrose/parsimonious` PEG grammar compiler (`backend/upstream_baseline/`, pinned at commit `eb79639859a9` with canonical LF bytes and 0 `.pyc` files) inside a hardened, CPU-local runtime built for Raspberry Pi 4B (4 GB RAM, Cortex-A72 ARM64).

1. **Admission Firewall (`backend/app/security.py`)**: Rejects raw/base64 Python pickle payloads, NUL bytes, UTF-8 BOMs, oversized payloads (`> PI_GATE_MAX_INPUT_BYTES`), and non-RFC-8259 JSON constructs (`NaN`, `Infinity`, duplicate object keys).
2. **15-Class OOD Redactor (`backend/app/security.py`)**: Applies timeout-bounded masking across 15 credential classes (`anthropic_api_key`, `openai_api_key`, `google_api_key`, `github_pat`, `aws_access_key`, `slack_token`, `stripe_secret_key`, `huggingface_token`, `pypi_token`, `npm_token`, `telegram_bot_token`, `jwt_token`, `private_key_block`, `dsn_credential`, `http_auth_header`) before generating previews when enabled. Error messages omit raw input. Do not store credentials in grammar definitions, which are persisted and listed verbatim.
3. **Iterative Bounded PEG VM (`backend/app/engine.py`)**: Evaluates `Literal`, `Regex` (with `timeout=regex_timeout_s`), `Sequence`, `OneOf`, `Lookahead`, and `Quantifier` expressions on an explicit Python stack (zero recursion) with an O(1) bounded LRU packrat cache (`(id(expr), pos) -> (end_pos, node_count)`), `max_depth`, `max_steps`, and `max_nodes` caps.
4. **Pi 4B Thermal & Memory Governor (`backend/app/governor.py`)**: Reads `/sys/class/thermal/thermal_zone0/temp` and process RSS, throttling the packrat cache to `2,048` entries at `75.0°C` (`512 MB` RSS budget) and shedding execution (`SHED` / HTTP `503` when requested) at `80.0°C` or `4,096 MB` RAM.
5. **SQLite WAL Durability (`backend/app/store.py`)**: Configures `PRAGMA journal_mode=WAL`, `PRAGMA synchronous=FULL`, and `PRAGMA busy_timeout=5000` for atomic custom grammar registration and parse audit logging.

## 2. Running Locally (CPU-Only)

### Backend
```bash
uv venv .venv --python 3.12
uv pip install --python .venv/Scripts/python.exe -e .
python -B -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000
```

### Frontend
```bash
cd frontend
npm install
npm run build
npx vite preview --host 127.0.0.1 --port 5173
```

## 3. Running Verification Gates

```bash
ruff check backend/app benchmarks tests/backend
mypy --strict backend/app benchmarks tests/backend
python -B benchmarks/run_sealed_benchmarks.py --sealed-dir "<SEALED_BENCHMARK_DIR>"
python -B -m pytest tests/backend
cd frontend && npx vitest --run && npx tsc --noEmit && npx vite build && npm audit
```
