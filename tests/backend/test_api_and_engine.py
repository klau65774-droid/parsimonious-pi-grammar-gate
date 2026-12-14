"""Comprehensive CPU-local test suite for parsimonious-pi-grammar-gate."""

from __future__ import annotations

import base64
import hashlib
import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.app.config import Settings
from backend.app.governor import verify_upstream_baseline
from backend.app.main import create_app
from backend.app.security import (
    REDACTION_CLASSES,
    check_anti_pickle,
    redact_secrets,
    validate_strict_rfc8259,
)


def _build_synthetic_secrets() -> list[tuple[str, str]]:
    """Construct 15 synthetic OOD test secrets programmatically without static token literals."""

    def segment(value: bytes) -> str:
        return base64.urlsafe_b64encode(value).decode().rstrip("=")

    a_seq = hashlib.sha256(b"test-alpha").hexdigest()[:32]
    b_seq = hashlib.sha256(b"test-beta").hexdigest()[:32]
    hex_like = b_seq.upper()
    header_b64 = segment(json.dumps({"alg": "HS256"}).encode())
    payload_b64 = segment(json.dumps({"aud": "tests"}).encode())
    sig_b64 = segment(hashlib.sha256(a_seq.encode()).digest())

    return [
        ("anthropic_api_key", "".join(["sk", "-ant-", "api03-", a_seq])),
        ("openai_api_key", "".join(["sk", "-proj-", a_seq])),
        ("google_api_key", "".join(["AI", "za", "Sy", b_seq, "9"])),
        ("github_pat", "".join(["gh", "p_", a_seq, "9999"])),
        ("aws_access_key", "".join(["AK", "IA", hex_like[:16]])),
        ("slack_token", "".join(["xo", "xb-", "1" * 12, "-", b_seq[:20]])),
        ("stripe_secret_key", "".join(["sk", "_live_", a_seq[:24]])),
        ("huggingface_token", "".join(["hf", "_", a_seq[:28]])),
        ("pypi_token", "".join(["py", "pi-", a_seq])),
        ("npm_token", "".join(["np", "m_", a_seq[:26]])),
        ("telegram_bot_token", "".join(["1" * 9, ":", "AA", a_seq[:32], "x"])),
        ("jwt_token", ".".join([header_b64, payload_b64, sig_b64])),
        (
            "private_key_block",
            "\n".join(
                [
                    "-----BEGIN " + "PRIVATE KEY-----",
                    segment(a_seq.encode()),
                    "-----END " + "PRIVATE KEY-----",
                ]
            ),
        ),
        ("dsn_credential", "".join(["postgres", "://", "svc:", b_seq, "@db.invalid:5432/pi"])),
        ("http_auth_header", "".join(["Authorization: ", "Bearer ", a_seq[:24]])),
    ]


def _benign_decoys() -> list[str]:
    """Return >= 18 benign inputs that must NEVER trigger false-positive redaction."""
    return [
        "request_id=550e8400-e29b-41d4-a716-446655440000",
        "sha256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "timestamp=2026-12-14T08:30:00Z",
        "order_id=" + "9" * 11,
        "Use a Bearer token in the Authorization header when calling local gateway.",
        "Authorization policy requires TLS 1.3 and rotated Bearer credentials.",
        "https://docs.example.org/api/v1/grammars?page=2&limit=50",
        "postgres://readonly_host:5432/edge_metrics",
        '{"tool": "read_gpio", "args": {"pin": 17, "mode": "input"}}',
        "cpu_temp_c = 54.25\nram_cap_mb = 4096\n",
        "cron = */5 * * * *",
        "git_commit = eb79639859a90000000000000000000000000000",
        "model_quant = Q4_K_M",
        "sk-short",
        "hf_short",
        "AKIA1234",
        "2026-12-14 12:00:00 INFO Worker healthy on port 8000",
        "lat=37.7749 lon=-122.4194 alt=12.4m",
    ]


def _make_settings(tmp_path: Path) -> Settings:
    repo_root = Path(__file__).resolve().parents[2]
    return Settings(
        host="127.0.0.1",
        port=8000,
        db_path=tmp_path / "test_gate.sqlite3",
        max_ram_mb=4096,
        rss_budget_mb=512,
        thermal_throttle_c=75.0,
        thermal_shed_c=80.0,
        max_input_bytes=262144,
        max_depth=128,
        max_steps=250000,
        max_nodes=50000,
        regex_timeout_s=0.05,
        cors_origins=("http://127.0.0.1:5173",),
        repo_root=repo_root,
        upstream_baseline_dir=repo_root / "backend" / "upstream_baseline",
        metrics_path=repo_root / "docs" / "test_metrics.json",
    )


def test_upstream_baseline_immutable_and_zero_pyc() -> None:
    repo_root = Path(__file__).resolve().parents[2]
    integrity = verify_upstream_baseline(repo_root / "backend" / "upstream_baseline")
    assert integrity.verified is True, integrity.error
    assert integrity.pyc_count == 0
    assert integrity.checked_files == 15


def test_health_telemetry_and_thermal_governor(tmp_path: Path) -> None:
    app = create_app(_make_settings(tmp_path))
    client = TestClient(app)

    r_health = client.get("/health")
    assert r_health.status_code == 200
    assert r_health.json()["status"] == "ok"

    r_tel = client.get("/api/v1/system/telemetry")
    assert r_tel.status_code == 200
    tel = r_tel.json()
    assert tel["ram_cap_mb"] == 4096
    assert tel["upstream_baseline_verified"] is True
    assert tel["sqlite_wal_status"]["journal_mode"] == "wal"
    assert tel["sqlite_wal_status"]["synchronous"] == 2
    assert tel["sqlite_wal_status"]["integrity"] == "ok"

    r_warm = client.get("/api/v1/system/telemetry", params={"simulated_temp_c": 75.5})
    assert r_warm.json()["thermal_state"] == "THROTTLED"
    assert r_warm.json()["packrat_cache_cap"] == 2048

    r_hot = client.get("/api/v1/system/telemetry", params={"simulated_temp_c": 80.5})
    assert r_hot.json()["thermal_state"] == "SHED"
    assert r_hot.json()["packrat_cache_cap"] == 0

    r_ram = client.get("/api/v1/system/telemetry", params={"simulated_rss_mb": 4096.0})
    assert r_ram.json()["thermal_state"] == "SHED"


def test_grammar_registry_and_sqlite_wal_crash_recovery(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path)
    app = create_app(settings)
    client = TestClient(app)

    r_list = client.get("/api/v1/grammars")
    assert r_list.status_code == 200
    names = {g["name"] for g in r_list.json()["grammars"]}
    assert {"json_tool_call", "edge_kv_config", "policy_expr", "cron_schedule"} <= names

    # Reject overwriting builtin
    r_overwrite = client.post(
        "/api/v1/grammars",
        json={
            "name": "json_tool_call",
            "title": "Override",
            "description": "Invalid overwrite",
            "rules_text": 'root = "ok"',
        },
    )
    assert r_overwrite.status_code == 400

    # Reject invalid PEG syntax
    r_bad = client.post(
        "/api/v1/grammars",
        json={
            "name": "broken_grammar",
            "title": "Broken",
            "description": "Missing RHS",
            "rules_text": "root =",
        },
    )
    assert r_bad.status_code == 422

    # Create valid custom grammar
    r_create = client.post(
        "/api/v1/grammars",
        json={
            "name": "gpio_cmd",
            "title": "GPIO Command DSL",
            "description": "Edge pin command grammar",
            "rules_text": 'cmd = action " " pin\naction = "READ" / "WRITE"\npin = ~r"GPIO\\d{1,2}"',
        },
    )
    assert r_create.status_code == 201
    assert r_create.json()["name"] == "gpio_cmd"

    # Simulate aborted transaction on SQLite WAL, then verify recovery & persisted grammar
    conn = sqlite3.connect(str(settings.db_path), isolation_level=None)
    conn.execute("BEGIN IMMEDIATE;")
    conn.execute(
        "INSERT INTO grammars (name, title, category, description, rules_text, "
        "default_rule, rule_count, sha256, created_at) "
        "VALUES ('uncommitted', 'x', 'custom', 'x', 'x=\"a\"', 'x', 1, '0', 0.0);"
    )
    conn.execute("ROLLBACK;")
    assert conn.execute("PRAGMA integrity_check;").fetchone()[0] == "ok"
    conn.close()

    app_reloaded = create_app(settings)
    client2 = TestClient(app_reloaded)
    names2 = {g["name"] for g in client2.get("/api/v1/grammars").json()["grammars"]}
    assert "gpio_cmd" in names2
    assert "uncommitted" not in names2


def test_parse_compare_deep_nesting_rfc8259_and_anti_pickle(tmp_path: Path) -> None:
    app = create_app(_make_settings(tmp_path))
    client = TestClient(app)

    # 1. Valid JSON tool call
    r_ok = client.post(
        "/api/v1/parse/compare",
        json={
            "grammar_name": "json_tool_call",
            "payload": '{"tool": "read_gpio", "args": {"pin": 17}}',
        },
    )
    assert r_ok.status_code == 200
    d_ok = r_ok.json()
    assert d_ok["baseline"]["status"] == "PASSED"
    assert d_ok["hardened"]["status"] == "PASSED"

    # 2. Deep nesting: upstream crashes with RecursionError, hardened handles cleanly without crash
    deep_360 = "[" * 360 + "1" + "]" * 360
    r_deep_pass = client.post(
        "/api/v1/parse/compare",
        json={
            "grammar_name": "json_tool_call",
            "payload": deep_360,
            "strict_rfc8259": False,
            "max_depth": 600,
            "max_steps": 500000,
            "max_nodes": 100000,
        },
    )
    assert r_deep_pass.status_code == 200
    d_deep = r_deep_pass.json()
    assert d_deep["baseline"]["status"] == "CRASHED"
    assert d_deep["baseline"]["error_type"] == "RecursionError"
    assert d_deep["hardened"]["status"] == "PASSED"

    # 3. Depth cap blocks excessive depth cleanly
    r_deep_cap = client.post(
        "/api/v1/parse/compare",
        json={
            "grammar_name": "json_tool_call",
            "payload": "[" * 80 + "1" + "]" * 80,
            "strict_rfc8259": False,
            "max_depth": 32,
        },
    )
    assert r_deep_cap.json()["hardened"]["status"] == "BUDGET_EXCEEDED"

    # 4. Strict RFC-8259 rejects NaN, Infinity, duplicate keys
    for bad_json in ['{"a": NaN}', '{"a": Infinity}', '{"dup": 1, "dup": 2}']:
        r_rfc = client.post(
            "/api/v1/parse/compare",
            json={
                "grammar_name": "json_tool_call",
                "payload": bad_json,
                "run_baseline": False,
                "strict_rfc8259": True,
            },
        )
        assert r_rfc.json()["admission"]["rfc8259_passed"] is False
        assert r_rfc.json()["hardened"]["status"] == "BLOCKED"

    # 5. Anti-pickle rejects binary & text pickle payloads
    for pkl in ["\x80\x04\x95\x05\x00\x00\x00", "gASVBQAAAAAAAACMBXBvc2l4lC4=", "cos\nsystem\n"]:
        r_pkl = client.post(
            "/api/v1/parse/compare",
            json={
                "grammar_name": "json_tool_call",
                "payload": pkl,
                "run_baseline": False,
                "strict_rfc8259": False,
            },
        )
        assert r_pkl.json()["admission"]["anti_pickle_passed"] is False
        assert r_pkl.json()["hardened"]["status"] == "BLOCKED"

    # 6. Thermal 80C shed returns HTTP 503 when enforce_http_503=True
    r_shed = client.post(
        "/api/v1/parse/compare",
        json={
            "grammar_name": "json_tool_call",
            "payload": '{"ok": true}',
            "run_baseline": False,
            "simulated_temp_c": 82.0,
            "enforce_http_503": True,
        },
    )
    assert r_shed.status_code == 503


def test_stream_probe_partial_complete_and_invalid(tmp_path: Path) -> None:
    app = create_app(_make_settings(tmp_path))
    client = TestClient(app)

    r_stream = client.post(
        "/api/v1/parse/stream-probe",
        json={
            "grammar_name": "json_tool_call",
            "chunks": ['{"tool":', ' "read_gpi', 'o", "pin": 17', "}"],
        },
    )
    assert r_stream.status_code == 200
    data = r_stream.json()
    states = [s["state"] for s in data["steps"]]
    assert states == ["PARTIAL_VALID", "PARTIAL_VALID", "PARTIAL_VALID", "COMPLETE"]
    assert data["final_state"] == "COMPLETE"

    r_bad = client.post(
        "/api/v1/parse/stream-probe",
        json={
            "grammar_name": "json_tool_call",
            "chunks": ['{"tool": ', "bad_bareword}"],
        },
    )
    assert r_bad.status_code == 200
    assert r_bad.json()["final_state"] == "INVALID_SYNTAX"


def test_15_class_ood_redaction_and_zero_benign_fpr(tmp_path: Path) -> None:
    assert len(REDACTION_CLASSES) == 15
    secrets = _build_synthetic_secrets()
    assert len(secrets) == 15

    app = create_app(_make_settings(tmp_path))
    client = TestClient(app)

    for expected_cls, secret in secrets:
        res = redact_secrets(f"prefix {secret} suffix")
        assert res.redacted_count >= 1, f"Missed {expected_cls}"
        assert expected_cls in res.matched_classes, f"Misclassified {expected_cls}: {res}"
        assert secret not in res.redacted_text, f"Partial leak for {expected_cls}"

    for decoy in _benign_decoys():
        r_scan = client.post("/api/v1/redact/scan", json={"text": decoy})
        assert r_scan.status_code == 200
        assert r_scan.json()["redacted_count"] == 0, f"False positive on decoy: {decoy}"


def test_openapi_schema_byte_identical() -> None:
    repo_root = Path(__file__).resolve().parents[2]
    openapi_file = repo_root / "backend" / "docs" / "openapi.json"
    assert openapi_file.is_file()
    raw = openapi_file.read_bytes()
    assert b"\r\n" not in raw
    app = create_app()
    expected = (json.dumps(app.openapi(), indent=2, sort_keys=True) + "\n").encode("utf-8")
    assert raw == expected


@pytest.mark.parametrize(
    "rules",
    [
        'r = r "z" / "a"',
        'r = t "x" / "y"\nt = "a"? r',
        'r = &"x" r / "x"',
        'r = ~r"(a+)+"',
        'r = ~r"(a|aa)*"',
        'r = ~r"a{9999999}"',
        'r = ~r"\\d+\\d+"',
        'r = b"abc"',
        "r =",
        pytest.param('r = "' + chr(0x4E00) * 11000 + '"', id="utf8-byte-cap"),
    ],
)
def test_unsafe_rules_rejected_everywhere(tmp_path: Path, rules: str) -> None:
    client = TestClient(create_app(_make_settings(tmp_path)))
    for url, data in [
        ("grammars", dict(name="trial", rules_text=rules, title="Trial", description="Tests")),
        ("parse/compare", dict(payload="a", custom_rules=rules)),
        ("parse/stream-probe", dict(chunks=["a"], custom_rules=rules)),
    ]:
        response = client.post("/api/v1/" + url, json=data)
        assert response.status_code == 422
        assert response.json()["detail"][0]["type"] == "value_error"
    assert len(client.get("/api/v1/grammars").json()["grammars"]) == 4


def test_grammar_compatibility_and_registry_metadata(tmp_path: Path) -> None:
    client = TestClient(create_app(_make_settings(tmp_path)))
    for grammar in client.get("/api/v1/grammars").json()["grammars"]:
        assert len(grammar["rules_text"].splitlines()) == grammar["rule_count"]
    for data in [
        dict(payload="*/15 * * * *", grammar_name="cron_schedule"),
        dict(payload="aaa", custom_rules='r = "a" r?'),
        dict(payload="sensor=123", custom_rules='r = ~r"[a-z]+" "=" ~r"[0-9.]+"'),
    ]:
        result = client.post("/api/v1/parse/compare", json=data).json()
        assert result["hardened"]["status"] == result["baseline"]["status"] == "PASSED"


def test_no_error_or_split_span_leaks(tmp_path: Path) -> None:
    client = TestClient(create_app(_make_settings(tmp_path)))
    token = dict(_build_synthetic_secrets())["github_pat"]
    duplicate = '{"' + token + '":1,"' + token + '":2}'
    for request, code in [
        (dict(payload=token, strict_rfc8259=False), 200),
        (dict(payload=duplicate), 200),
        (dict(payload="{}", grammar_name=token), 404),
        (dict(payload="{}", custom_rules="r = " + token), 422),
        (dict(max_depth=token), 422),
    ]:
        response = client.post("/api/v1/parse/compare", json=request)
        assert response.status_code == code
        assert token[:10] not in response.text
        assert "Traceback" not in response.text
    scan = client.post("/api/v1/redact/scan", json={"text": duplicate, "check_rfc8259": True})
    assert token not in scan.text
    for name, value in _build_synthetic_secrets():
        chunks = ["prefix " + value[:3], "", value[3:-2], value[-2:] + " suffix"]
        result = client.post("/api/v1/parse/stream-probe", json={"chunks": chunks}).json()
        expected = redact_secrets("".join(chunks))
        assert result["redacted_count"] == 1, name
        assert "".join(step["chunk"] for step in result["steps"]) == expected.redacted_text


def test_partial_overlap_and_long_key_masked() -> None:
    samples = dict(_build_synthetic_secrets())
    combined = samples["http_auth_header"] + samples["private_key_block"]
    masked = redact_secrets(combined)
    assert len(masked.spans) == 1
    assert masked.spans[0].end == len(combined)
    assert masked.redacted_text == "Authorization: [REDACTED:http_auth_header]"
    header = samples["private_key_block"].splitlines()[0]
    assert redact_secrets(header + "\n" + "B" * 9000).redacted_text == (
        "[REDACTED:private_key_block]"
    )


def test_anti_pickle_variants_and_strict_json() -> None:
    for protocol in range(2, 6):
        raw = bytes([128, protocol]) + b"N."
        encoded = base64.b64encode(raw).decode()
        for text in [
            raw.decode("latin-1"),
            encoded,
            encoded.rstrip("="),
            encoded[:2] + "\n" + encoded[2:],
        ]:
            assert not check_anti_pickle("\ufeff  " + text)[0]
    assert not check_anti_pickle("  cexample.module\r\nsymbol\r\n")[0]
    for invalid in [
        "\x00",
        "\ufeff{}",
        "NaN",
        "-Infinity",
        "Infinity",
        "1e309",
        '{"a":0,"\\u0061":1}',
        '"\\ud800"',
        '{"\\udfff":0}',
    ]:
        assert not validate_strict_rfc8259(invalid)[0]
    assert validate_strict_rfc8259('"\\ud83d\\ude80"')[0]


def test_http_envelope_cors_and_limits(tmp_path: Path) -> None:
    cfg = replace(_make_settings(tmp_path), max_input_bytes=6)
    client = TestClient(create_app(cfg))
    url = "/api/v1/parse/compare"
    for raw in [
        b'{"payload":"a","payload":"b"}',
        b'{"payload":"","max_depth":NaN}',
        b'{"payload":"\\ud800"}',
        b'{"payload":"\xff"}',
        b"\xef\xbb\xbf{}",
        b"{}" + b" " * 4194304,
    ]:
        error = client.post(url, content=raw, headers={"Content-Type": "application/json"})
        assert error.status_code == 400
        assert set(error.json()) == {"detail"}
    for origin in [cfg.cors_origins[0], "https://foreign.invalid", "null"]:
        res = client.options(
            url, headers={"Origin": origin, "Access-Control-Request-Method": "POST"}
        )
        allowed = origin == cfg.cors_origins[0]
        assert res.status_code == (200 if allowed else 400)
        assert res.headers.get("access-control-allow-origin") == (origin if allowed else None)
        assert "access-control-allow-credentials" not in res.headers
    for data, verdict in [
        (dict(payload='"' + chr(0x4E00) * 2 + '"'), "BLOCKED"),
        (dict(payload="{}", simulated_temp_c=80), "THERMAL_SHED"),
        (dict(payload="{}", simulated_rss_mb=4096), "THERMAL_SHED"),
    ]:
        result = client.post(url, json=data).json()
        assert result["baseline"]["status"] == "SKIPPED"
        assert result["hardened"]["status"] == verdict
    assert (
        client.post(
            url, json=dict(payload="{}", simulated_rss_mb=4096, enforce_http_503=True)
        ).status_code
        == 503
    )


def test_stream_prefix_and_request_budget(tmp_path: Path) -> None:
    client = TestClient(create_app(_make_settings(tmp_path)))
    for text in ["1.", "1e", "-1e-", '{"k":1.']:
        res = client.post("/api/v1/parse/stream-probe", json={"chunks": [text]})
        assert res.json()["final_state"] == "PARTIAL_VALID"
    for text in ["01", "1e309", '{"k":1,"k":2}']:
        res = client.post("/api/v1/parse/stream-probe", json={"chunks": [text]})
        assert res.json()["final_state"] == "INVALID_SYNTAX"
    res = client.post("/api/v1/parse/stream-probe", json={"chunks": ["1"] * 50, "max_steps": 100})
    assert res.json()["final_state"] == "BUDGET_EXCEEDED"
    assert len(res.json()["steps"]) < 50


def test_metrics_and_contract(tmp_path: Path) -> None:
    cfg = _make_settings(tmp_path)
    app = create_app(cfg)
    spec = app.openapi()
    assert {(method, path) for path, ops in spec["paths"].items() for method in ops} == {
        ("get", "/health"),
        ("get", "/api/v1/system/telemetry"),
        ("get", "/api/v1/grammars"),
        ("post", "/api/v1/grammars"),
        ("post", "/api/v1/parse/compare"),
        ("post", "/api/v1/parse/stream-probe"),
        ("post", "/api/v1/redact/scan"),
        ("get", "/api/v1/benchmarks/latest"),
    }
    assert "503" in spec["paths"]["/api/v1/parse/compare"]["post"]["responses"]
    url = "/api/v1/benchmarks/latest"
    assert TestClient(app).get(url).status_code == 200
    local = tmp_path / "metrics.json"
    client = TestClient(create_app(replace(cfg, metrics_path=local)))
    assert client.get(url).json() == {"detail": "Sealed benchmark report not generated yet"}
    assert client.get(url).status_code == 404
    for key in ["evaluated_source_hashes", "sealed_manifest_sha256", "upstream_commit_sha"]:
        metrics = json.loads(cfg.metrics_path.read_bytes())
        metrics["provenance"][key] = {}
        local.write_bytes(json.dumps(metrics).encode())
        assert client.get(url).status_code == 503


def test_concurrent_wal_and_parameter_binding(tmp_path: Path) -> None:
    from backend.app.store import GrammarAuditStore

    cfg = _make_settings(tmp_path)
    client = TestClient(create_app(cfg))
    name = "trial_grammar"
    description = "Quoted value '); --"
    response = client.post(
        "/api/v1/grammars",
        json={"name": name, "title": "Text", "description": description, "rules_text": 'r = "a"'},
    )
    assert response.status_code == 201
    stores = [GrammarAuditStore(cfg.db_path) for _ in range(4)]
    record = stores[0].get_grammar(name)
    assert record is not None and record.description == description

    def append(index: int) -> None:
        stores[index % len(stores)].record_audit(
            request_id=str(index),
            grammar_name=name,
            hardened_status="PASSED",
            baseline_status="SKIPPED",
            redacted_count=0,
            steps_used=1,
            duration_ms=0.1,
            thermal_state="NORMAL",
        )

    with ThreadPoolExecutor(max_workers=4) as workers:
        list(workers.map(append, range(24)))
    wal = stores[0].wal_status()
    assert wal.audit_events_count == 24
    assert wal.integrity == "ok" and wal.synchronous == 2 and wal.journal_mode == "wal"


def test_rss_uses_pointer_sized_process_handle(monkeypatch: pytest.MonkeyPatch) -> None:
    import ctypes
    from types import SimpleNamespace

    from backend.app import governor

    def get_memory(handle: ctypes.c_void_p, counters: object, size: int) -> int:
        assert isinstance(handle, ctypes.c_void_p)
        assert handle.value == ctypes.c_void_p(-1).value
        return 1

    libs = SimpleNamespace(
        kernel32=SimpleNamespace(GetCurrentProcess=lambda: -1),
        psapi=SimpleNamespace(GetProcessMemoryInfo=get_memory),
    )
    monkeypatch.setattr(governor, "sys", SimpleNamespace(platform="win32"))
    monkeypatch.setattr(governor, "os", SimpleNamespace(name="nt"))
    monkeypatch.setattr(ctypes, "windll", libs, raising=False)
    assert governor.read_process_rss_mb() == 0.0
