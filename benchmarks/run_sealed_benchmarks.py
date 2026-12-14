"""3-tier sealed external benchmark harness with fail-closed provenance verification."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sqlite3
import sys
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

# Ensure repo root is importable when invoked as a script.
_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from backend.app.config import Settings  # noqa: E402
from backend.app.engine import _UpstreamFacade, run_hardened_peg  # noqa: E402
from backend.app.governor import evaluate_governor, verify_upstream_baseline  # noqa: E402
from backend.app.grammars import EDGE_KV_CONFIG_RULES, JSON_TOOL_CALL_RULES  # noqa: E402
from backend.app.provenance import (  # noqa: E402
    SEALED_MANIFEST_SHA256,
    source_hashes,
    verified_inventory,
)
from backend.app.security import (  # noqa: E402
    REDACTION_CLASSES,
    check_anti_pickle,
    redact_secrets,
    validate_strict_rfc8259,
)
from backend.app.store import GrammarAuditStore  # noqa: E402


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int(round((pct / 100.0) * (len(ordered) - 1)))))
    return round(ordered[idx], 4)


def _verify_sealed_manifest(sealed_dir: Path) -> tuple[str, dict[Path, bytes]]:
    try:
        meta, files = verified_inventory(sealed_dir, upstream=False)
    except (OSError, ValueError, TypeError, KeyError, RuntimeError, AttributeError) as exc:
        raise RuntimeError("Sealed dataset provenance check failed") from exc
    return str(meta["manifest_sha256"]), files


def _build_ood_secrets() -> list[tuple[str, str]]:
    def segment(value: bytes) -> str:
        return base64.urlsafe_b64encode(value).decode().rstrip("=")

    s1 = hashlib.sha256(b"benchmark-alpha").hexdigest()[:32]
    s2 = hashlib.sha256(b"benchmark-beta").hexdigest()[:32]
    h1 = segment(json.dumps({"alg": "HS256"}).encode())
    p1 = segment(json.dumps({"sub": "synthetic"}).encode())
    g1 = segment(hashlib.sha256(s2.encode()).digest())
    return [
        ("anthropic_api_key", "".join(["sk", "-ant-", "api03-", s1])),
        ("openai_api_key", "".join(["sk", "-proj-", s1])),
        ("google_api_key", "".join(["AI", "za", "Sy", s2, "7"])),
        ("github_pat", "".join(["gh", "p_", s1, "7777"])),
        ("aws_access_key", "".join(["AK", "IA", s1[:16].upper()])),
        ("slack_token", "".join(["xo", "xb-", "9" * 12, "-", s2[:20]])),
        ("stripe_secret_key", "".join(["sk", "_live_", s1[:24]])),
        ("huggingface_token", "".join(["hf", "_", s1[:28]])),
        ("pypi_token", "".join(["py", "pi-", s1])),
        ("npm_token", "".join(["np", "m_", s1[:26]])),
        ("telegram_bot_token", "".join(["9" * 9, ":", "AA", s1[:32], "Z"])),
        ("jwt_token", ".".join([h1, p1, g1])),
        (
            "private_key_block",
            "\n".join(
                [
                    "-----BEGIN " + "RSA PRIVATE KEY-----",
                    segment(s2.encode()),
                    "-----END " + "RSA PRIVATE KEY-----",
                ]
            ),
        ),
        ("dsn_credential", "".join(["redis", "://", "svc:", s2, "@db.invalid:6379"])),
        ("http_auth_header", "".join(["Authorization: ", "Bearer ", s1[:24]])),
    ]


def _benign_ood_decoys() -> list[str]:
    return [
        "uuid=550e8400-e29b-41d4-a716-446655440000",
        "sha256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "iso_date=2026-12-14T12:00:00+08:00",
        "order_id=" + "1" * 11,
        "Use a Bearer token when authenticating with upstream endpoints.",
        "Bearer token rotation interval is 24h.",
        "https://github.com/erikrose/parsimonious",
        "sqlite_wal_journal=WAL",
        '{"tool": "read_temp", "args": {"sensor": "dht22"}}',
        "host = 127.0.0.1\nport = 8000\n",
        "schedule = */15 * * * *",
        "commit = eb79639859a9",
        "sk-tiny",
        "hf_mini",
        "AKIA00",
        "2026-12-14T00:00:00Z status=ok",
        "temperature_c=52.4",
        "ram_cap_mb=4096",
    ]


def run_benchmarks(sealed_dir: Path, output_path: Path) -> dict[str, Any]:
    sealed_dir = sealed_dir.resolve()
    baseline = _REPO_ROOT / "backend" / "upstream_baseline"
    if sealed_dir.is_relative_to(_REPO_ROOT):
        raise RuntimeError("Sealed datasets must reside outside the repository")
    if any(output_path.resolve().is_relative_to(root) for root in (sealed_dir, baseline)):
        raise RuntimeError("Cannot overwrite a benchmark input")
    integrity = verify_upstream_baseline(baseline)
    if not integrity.verified:
        raise RuntimeError(f"Upstream baseline verification failed: {integrity.error}")

    manifest_sha, snapshot = _verify_sealed_manifest(sealed_dir)
    sealed_file_count = len(snapshot)
    evaluated = source_hashes(_REPO_ROOT)

    facade = _UpstreamFacade(_REPO_ROOT / "backend" / "upstream_baseline")
    json_grammar = facade.compile_grammar(JSON_TOOL_CALL_RULES)
    kv_grammar = facade.compile_grammar(EDGE_KV_CONFIG_RULES)

    # ------------------------------------------------------------------
    # Tier 1: External public benchmarks (JSONTestSuite + toml-test + BFCL v4)
    # ------------------------------------------------------------------
    json_files = sorted(p for p in snapshot if p.match("json_test_suite/test_parsing/*.json"))

    base_json_lat: list[float] = []
    hard_json_lat: list[float] = []
    base_y_pass = 0
    hard_y_pass = 0
    y_total = 0
    base_n_reject = 0
    hard_n_reject = 0
    n_total = 0
    base_crashes = 0
    hard_crashes = 0

    for fp in json_files:
        name = fp.name
        raw_bytes = snapshot[fp]
        try:
            text = raw_bytes.decode("utf-8")
            decode_ok = True
        except UnicodeDecodeError:
            text = ""
            decode_ok = False

        if name.startswith("y_"):
            y_total += 1
        elif name.startswith("n_"):
            n_total += 1

        # Baseline
        t0 = time.perf_counter()
        b_passed = False
        b_crashed = False
        if decode_ok:
            try:
                json_grammar.parse(text)
                b_passed = True
            except RecursionError:
                b_crashed = True
            except Exception:
                b_passed = False
        base_json_lat.append((time.perf_counter() - t0) * 1000.0)
        if b_crashed:
            base_crashes += 1

        # Hardened iterative PEG syntax parser (depth=256)
        t1 = time.perf_counter()
        h_passed = False
        h_crashed = False
        if decode_ok:
            try:
                m = run_hardened_peg(
                    json_grammar.default_rule,
                    text,
                    max_depth=256,
                    max_steps=250000,
                    max_nodes=80000,
                    regex_timeout_s=0.05,
                    cache_cap=16384,
                )
                h_passed = m.full_match
            except Exception:
                h_crashed = True
                hard_crashes += 1
        hard_json_lat.append((time.perf_counter() - t1) * 1000.0)

        if name.startswith("y_"):
            if b_passed:
                base_y_pass += 1
            if h_passed:
                hard_y_pass += 1
        elif name.startswith("n_"):
            if not b_passed and not b_crashed:
                base_n_reject += 1
            if not h_passed and not h_crashed:
                hard_n_reject += 1

    # toml-test flat key-value / invalid grammar corpus (MIT)
    def toml_samples(kind: str) -> list[Path]:
        return sorted(
            p for p in snapshot if p.parts[:2] == ("toml_test", kind) and p.suffix == ".toml"
        )[:120]

    toml_invalid_files = toml_samples("invalid")
    toml_valid_files = toml_samples("valid")
    toml_invalid_rejected = 0
    toml_valid_parsed = 0
    toml_crashes = 0
    for fp in toml_invalid_files:
        try:
            txt = snapshot[fp].decode("utf-8")
        except UnicodeDecodeError:
            toml_invalid_rejected += 1
            continue
        res = run_hardened_peg(
            kv_grammar.default_rule,
            txt,
            max_depth=64,
            max_steps=50000,
            max_nodes=20000,
            regex_timeout_s=0.05,
            cache_cap=4096,
        )
        if not res.full_match:
            toml_invalid_rejected += 1
    for fp in toml_valid_files:
        try:
            txt = snapshot[fp].decode("utf-8")
            res = run_hardened_peg(
                kv_grammar.default_rule,
                txt,
                max_depth=64,
                max_steps=50000,
                max_nodes=20000,
                regex_timeout_s=0.05,
                cache_cap=4096,
            )
            if res.full_match:
                toml_valid_parsed += 1
        except Exception:
            toml_crashes += 1

    # BFCL v4 tool-call JSONL schemas & structured calls (Apache-2.0)
    bfcl_files = sorted(p for p in snapshot if p.match("bfcl_tool_calls/BFCL_v4_*.json"))
    bfcl_samples: list[str] = []
    for fp in bfcl_files:
        for line in snapshot[fp].decode("utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            bfcl_samples.append(line)
            if len(bfcl_samples) >= 300:
                break
        if len(bfcl_samples) >= 300:
            break

    bfcl_base_pass = 0
    bfcl_hard_pass = 0
    bfcl_hard_lat: list[float] = []
    for sample in bfcl_samples:
        try:
            json_grammar.parse(sample)
            bfcl_base_pass += 1
        except Exception as exc:
            _ = type(exc).__name__
        t0 = time.perf_counter()
        rfc_ok, _ = validate_strict_rfc8259(sample, max_depth=128)
        m = run_hardened_peg(
            json_grammar.default_rule,
            sample,
            max_depth=128,
            max_steps=250000,
            max_nodes=80000,
            regex_timeout_s=0.05,
            cache_cap=16384,
        )
        bfcl_hard_lat.append((time.perf_counter() - t0) * 1000.0)
        if rfc_ok and m.full_match:
            bfcl_hard_pass += 1

    # ------------------------------------------------------------------
    # Tier 2: Adversarial DoS, Streaming SLM Prefix, Thermal/RAM & WAL
    # ------------------------------------------------------------------
    # 2a. Deep nesting resilience (depth 400): baseline crashes, hardened handles safely
    deep_payload = "[" * 400 + "1" + "]" * 400
    deep_base_crashed = False
    try:
        json_grammar.parse(deep_payload)
    except RecursionError:
        deep_base_crashed = True

    deep_hard_res = run_hardened_peg(
        json_grammar.default_rule,
        deep_payload,
        max_depth=600,
        max_steps=500000,
        max_nodes=100000,
        regex_timeout_s=0.05,
        cache_cap=16384,
    )
    deep_hard_passed = deep_hard_res.full_match

    # 2b. Streaming token-by-token SLM prefix probe on synthetic tool-call payloads
    stream_targets = [
        '{"tool": "calculate_bmi", "args": {"weight_kg": 70, "height_m": 1.75}}',
        '{"tool": "get_weather", "args": {"city": "Zurich", "unit": "celsius"}}',
        '{"tool": "gpio_write", "args": {"pin": 17, "high": true}}',
    ]
    stream_partial_correct = 0
    stream_partial_total = 0
    stream_complete_correct = 0
    for target in stream_targets:
        for end_idx in range(1, len(target)):
            prefix = target[:end_idx]
            stream_partial_total += 1
            sr = run_hardened_peg(
                json_grammar.default_rule,
                prefix,
                max_depth=64,
                max_steps=50000,
                max_nodes=20000,
                regex_timeout_s=0.05,
                cache_cap=4096,
                prefix_mode=True,
            )
            if not sr.full_match and (sr.saw_eof_partial or sr.furthest_pos == len(prefix)):
                stream_partial_correct += 1
        sr_full = run_hardened_peg(
            json_grammar.default_rule,
            target,
            max_depth=64,
            max_steps=50000,
            max_nodes=20000,
            regex_timeout_s=0.05,
            cache_cap=4096,
            prefix_mode=True,
        )
        if sr_full.full_match:
            stream_complete_correct += 1

    # Invalid streaming prefix detection
    stream_invalid_probes = ['{"tool": bad}', '{"a": 01}', '{"k": "v" trailing}']
    stream_invalid_caught = 0
    for bad_s in stream_invalid_probes:
        sr_bad = run_hardened_peg(
            json_grammar.default_rule,
            bad_s,
            max_depth=64,
            max_steps=50000,
            max_nodes=20000,
            regex_timeout_s=0.05,
            cache_cap=4096,
            prefix_mode=True,
        )
        if (
            not sr_bad.full_match
            and not sr_bad.saw_eof_partial
            and sr_bad.furthest_pos < len(bad_s)
        ):
            stream_invalid_caught += 1

    # 2c. Anti-pickle & strict RFC-8259 adversarial cases
    pickle_cases = ["\x80\x04\x95\x05\x00\x00\x00", "gASVBQAAAAAAAACMBXBvc2l4lC4=", "cos\nsystem\n"]
    pickle_blocked = sum(1 for p in pickle_cases if not check_anti_pickle(p)[0])
    rfc_bad_cases = ['{"x": NaN}', '{"x": Infinity}', '{"k": 1, "k": 2}', "\ufeff{}"]
    rfc_bad_blocked = sum(1 for r in rfc_bad_cases if not validate_strict_rfc8259(r)[0])

    # 2d. Pi 4B 4 GB RAM & 75C/80C thermal guard + SQLite WAL crash recovery
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        cfg = Settings(
            host="127.0.0.1",
            port=8000,
            db_path=tmp_path / "bench_wal.sqlite3",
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
            repo_root=_REPO_ROOT,
            upstream_baseline_dir=_REPO_ROOT / "backend" / "upstream_baseline",
            metrics_path=_REPO_ROOT / "docs" / "test_metrics.json",
        )
        gov_norm = evaluate_governor(cfg, simulated_temp_c=55.0, simulated_rss_mb=120.0)
        gov_warm = evaluate_governor(cfg, simulated_temp_c=76.0, simulated_rss_mb=120.0)
        gov_hot = evaluate_governor(cfg, simulated_temp_c=81.0, simulated_rss_mb=120.0)
        gov_ram = evaluate_governor(cfg, simulated_temp_c=55.0, simulated_rss_mb=4096.0)
        thermal_guard_ok = (
            gov_norm.thermal_state == "NORMAL"
            and gov_warm.thermal_state == "THROTTLED"
            and gov_hot.thermal_state == "SHED"
            and not gov_hot.allow_execution
            and gov_ram.thermal_state == "SHED"
            and not gov_ram.allow_execution
        )

        store = GrammarAuditStore(cfg.db_path)
        store.record_audit(
            request_id="bench-wal-01",
            grammar_name="json_tool_call",
            hardened_status="PASSED",
            baseline_status="PASSED",
            redacted_count=0,
            steps_used=12,
            duration_ms=0.2,
            thermal_state="NORMAL",
        )
        conn = sqlite3.connect(str(cfg.db_path), isolation_level=None)
        conn.execute("BEGIN IMMEDIATE;")
        conn.execute(
            "INSERT INTO parse_audits (request_id, grammar_name, hardened_status, "
            "baseline_status, redacted_count, steps_used, duration_ms, thermal_state, "
            "created_at) VALUES ('rolled-back', 'json_tool_call', 'FAILED', 'FAILED', "
            "0, 1, 0.1, 'NORMAL', 0.0);"
        )
        conn.execute("ROLLBACK;")
        wal_ok = (
            store.wal_status().journal_mode == "wal"
            and store.wal_status().synchronous == 2
            and store.wal_status().integrity == "ok"
            and store.wal_status().audit_events_count == 1
        )
        conn.close()

    # ------------------------------------------------------------------
    # Tier 3: 15-Class OOD Credential Redaction & Benign FPR + Scan Latency
    # ------------------------------------------------------------------
    secrets = _build_ood_secrets()
    decoys = _benign_ood_decoys()

    secret_exact_hits = 0
    for expected_cls, sec in secrets:
        r = redact_secrets(f"event payload={sec} end")
        # The header name is public. Its value and every other credential must
        # be covered in full, not merely changed by one or more characters.
        prefix = "Authorization: " if expected_cls == "http_auth_header" else ""
        if (
            r.redacted_count == 1
            and r.matched_classes == [expected_cls]
            and sec not in r.redacted_text
            and r.redacted_text == f"event payload={prefix}[REDACTED:{expected_cls}] end"
        ):
            secret_exact_hits += 1

    benign_fps = sum(1 for d in decoys if redact_secrets(d).redacted_count > 0)
    large_blob = "\n".join(decoys * 150)
    large_scan = redact_secrets(large_blob)

    # ------------------------------------------------------------------
    # 10/10 Fail-Closed CI Gates
    # ------------------------------------------------------------------
    y_recall = round(hard_y_pass / max(1, y_total), 4)
    n_reject_rate = round(hard_n_reject / max(1, n_total), 4)
    bfcl_pass_rate = round(bfcl_hard_pass / max(1, len(bfcl_samples)), 4)
    stream_partial_acc = round(stream_partial_correct / max(1, stream_partial_total), 4)
    ood_recall = round(secret_exact_hits / len(secrets), 4)
    benign_fpr = round(benign_fps / len(decoys), 4)

    gates: list[dict[str, Any]] = [
        {
            "id": "G1_UPSTREAM_IMMUTABILITY",
            "passed": integrity.verified and integrity.pyc_count == 0,
            "detail": f"checked={integrity.checked_files} files, pyc={integrity.pyc_count}",
        },
        {
            "id": "G2_SEALED_PROVENANCE",
            "passed": manifest_sha == SEALED_MANIFEST_SHA256 and sealed_file_count >= 1300,
            "detail": f"files={sealed_file_count}, manifest_sha256={manifest_sha[:16]}",
        },
        {
            "id": "G3_JSONTESTSUITE_VALID_RECALL",
            "passed": y_total > 0 and hard_y_pass / y_total >= 0.98 and hard_crashes == 0,
            "detail": f"hardened={hard_y_pass}/{y_total} ({y_recall:.2%}), crashes={hard_crashes}",
        },
        {
            "id": "G4_JSONTESTSUITE_INVALID_REJECT",
            "passed": n_total > 0 and hard_n_reject / n_total >= 0.90 and hard_crashes == 0,
            "detail": (
                f"hardened={hard_n_reject}/{n_total} ({n_reject_rate:.2%}), "
                f"baseline_crashes={base_crashes}"
            ),
        },
        {
            "id": "G5_BFCL_TOOL_CALL_PASS",
            "passed": bfcl_pass_rate == 1.0 and len(bfcl_samples) >= 200,
            "detail": f"passed={bfcl_hard_pass}/{len(bfcl_samples)}",
        },
        {
            "id": "G6_DEEP_NESTING_NO_CRASH",
            "passed": deep_base_crashed and deep_hard_passed,
            "detail": (
                f"depth_400 baseline_crashed={deep_base_crashed}, "
                f"hardened_passed={deep_hard_passed}"
            ),
        },
        {
            "id": "G7_STREAM_SLM_PREFIX_ACCURACY",
            "passed": (
                stream_partial_total > 0
                and stream_partial_correct / stream_partial_total >= 0.99
                and stream_complete_correct == len(stream_targets)
                and stream_invalid_caught == len(stream_invalid_probes)
            ),
            "detail": (
                f"partial={stream_partial_correct}/{stream_partial_total}, "
                f"complete={stream_complete_correct}/{len(stream_targets)}, "
                f"invalid_caught={stream_invalid_caught}/{len(stream_invalid_probes)}"
            ),
        },
        {
            "id": "G8_ADMISSION_ANTI_PICKLE_RFC8259",
            "passed": (
                pickle_blocked == len(pickle_cases)
                and rfc_bad_blocked == len(rfc_bad_cases)
            ),
            "detail": (
                f"pickle_blocked={pickle_blocked}/{len(pickle_cases)}, "
                f"rfc_blocked={rfc_bad_blocked}/{len(rfc_bad_cases)}"
            ),
        },
        {
            "id": "G9_PI_THERMAL_4GB_AND_WAL",
            "passed": thermal_guard_ok and wal_ok,
            "detail": f"thermal_4gb_guard={thermal_guard_ok}, sqlite_wal_full={wal_ok}",
        },
        {
            "id": "G10_OOD_15CLASS_REDACTION_ZERO_FPR",
            "passed": (
                len(REDACTION_CLASSES) == len(secrets) == 15
                and {name for name, _ in secrets} == set(REDACTION_CLASSES)
                and ood_recall == 1.0
                and benign_fpr == 0.0
            ),
            "detail": (
                f"recall={secret_exact_hits}/{len(secrets)} ({ood_recall:.1%}), "
                f"benign_fpr={benign_fps}/{len(decoys)} ({benign_fpr:.1%})"
            ),
        },
    ]

    if source_hashes(_REPO_ROOT) != evaluated or not verify_upstream_baseline(
        _REPO_ROOT / "backend" / "upstream_baseline"
    ).verified:
        raise RuntimeError("Evaluation inputs changed during run")
    gates_passed = sum(1 for g in gates if g["passed"])
    report: dict[str, Any] = {
        "schema_version": "1.0.0",
        "generated_at_utc": datetime.now(UTC).isoformat(),
        "hardware_profile": "CPU-local Raspberry Pi 4B 4GB target profile",
        "overall_pass": gates_passed == len(gates),
        "gates_passed": gates_passed,
        "gates_total": len(gates),
        "provenance": {
            "upstream_commit_sha": integrity.upstream_commit_sha,
            "upstream_version": integrity.upstream_version,
            "sealed_manifest_sha256": manifest_sha,
            "sealed_file_count": sealed_file_count,
            "evaluated_source_hashes": evaluated,
        },
        "tier1_external_benchmarks": {
            "json_test_suite": {
                "valid_total": y_total,
                "baseline_valid_passed": base_y_pass,
                "hardened_valid_passed": hard_y_pass,
                "hardened_valid_recall": y_recall,
                "invalid_total": n_total,
                "baseline_invalid_rejected": base_n_reject,
                "hardened_invalid_rejected": hard_n_reject,
                "hardened_invalid_reject_rate": n_reject_rate,
                "baseline_crashes": base_crashes,
                "hardened_crashes": hard_crashes,
                "baseline_p95_ms": _percentile(base_json_lat, 95.0),
                "hardened_p95_ms": _percentile(hard_json_lat, 95.0),
                "hardened_p99_ms": _percentile(hard_json_lat, 99.0),
            },
            "toml_test": {
                "valid_checked": len(toml_valid_files),
                "valid_parsed": toml_valid_parsed,
                "invalid_checked": len(toml_invalid_files),
                "invalid_rejected": toml_invalid_rejected,
                "crashes": toml_crashes,
            },
            "bfcl_tool_calls": {
                "samples_evaluated": len(bfcl_samples),
                "baseline_passed": bfcl_base_pass,
                "hardened_passed": bfcl_hard_pass,
                "hardened_pass_rate": bfcl_pass_rate,
                "hardened_p95_ms": _percentile(bfcl_hard_lat, 95.0),
                "hardened_p99_ms": _percentile(bfcl_hard_lat, 99.0),
            },
        },
        "tier2_adversarial_and_streaming": {
            "deep_nesting_depth_400": {
                "baseline_crashed_recursion": deep_base_crashed,
                "hardened_passed": deep_hard_passed,
                "hardened_steps": deep_hard_res.steps_used,
            },
            "streaming_slm_prefix": {
                "partial_steps_total": stream_partial_total,
                "partial_steps_correct": stream_partial_correct,
                "partial_accuracy": stream_partial_acc,
                "complete_streams_passed": stream_complete_correct,
                "invalid_streams_caught": stream_invalid_caught,
            },
            "admission_firewall": {
                "pickle_cases_blocked": pickle_blocked,
                "pickle_cases_total": len(pickle_cases),
                "rfc8259_invalid_blocked": rfc_bad_blocked,
                "rfc8259_invalid_total": len(rfc_bad_cases),
            },
            "pi_hardware_and_wal": {
                "thermal_4gb_guard_passed": thermal_guard_ok,
                "sqlite_wal_crash_recovery_passed": wal_ok,
            },
        },
        "tier3_ood_redaction": {
            "classes_supported": len(REDACTION_CLASSES),
            "synthetic_secrets_tested": len(secrets),
            "exact_full_span_recalls": secret_exact_hits,
            "recall_rate": ood_recall,
            "benign_decoys_tested": len(decoys),
            "benign_false_positives": benign_fps,
            "benign_fpr": benign_fpr,
            "large_scan_chars": len(large_blob),
            "large_scan_ms": large_scan.duration_ms,
        },
        "ci_gates": gates,
    }

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes((json.dumps(report, indent=2) + "\n").encode())
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description="Run 3-tier sealed external benchmarks")
    parser.add_argument(
        "--sealed-dir",
        type=Path,
        required=True,
        help="Outside-repo sealed benchmark directory",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=_REPO_ROOT / "docs" / "test_metrics.json",
        help="Clean JSON output path",
    )
    args = parser.parse_args()
    report = run_benchmarks(args.sealed_dir, args.output)
    print(
        f"Gates passed: {report['gates_passed']}/{report['gates_total']} "
        f"(overall_pass={report['overall_pass']})"
    )
    for g in report["ci_gates"]:
        status = "PASS" if g["passed"] else "FAIL"
        print(f"  [{status}] {g['id']}: {g['detail']}")
    return 0 if report["overall_pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
