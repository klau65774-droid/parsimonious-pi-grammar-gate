export type ThemeMode = 'light' | 'dark';

export type TabKey = 'lab' | 'stream' | 'security' | 'benchmarks';

export type ThermalState = 'NORMAL' | 'THROTTLED' | 'SHED';

export interface HealthResponse {
  status: 'ok';
  engine: string;
  upstream_version: string;
}

export interface SqliteWalStatus {
  journal_mode: string;
  synchronous: number;
  integrity: string;
  grammars_count: number;
  audit_events_count: number;
}

export interface TelemetryResponse {
  hardware_target: string;
  ram_cap_mb: number;
  rss_budget_mb: number;
  current_rss_mb: number;
  temperature_c: number;
  thermal_state: ThermalState;
  packrat_cache_cap: number;
  sqlite_wal_status: SqliteWalStatus;
  upstream_baseline_verified: boolean;
  upstream_commit_sha: string;
}

export interface GrammarRecord {
  name: string;
  title: string;
  category: 'builtin' | 'custom';
  description: string;
  rules_text: string;
  default_rule: string;
  rule_count: number;
  sha256: string;
}

export interface ParseCompareResponse {
  request_id: string;
  grammar_name: string;
  admission: {
    anti_pickle_passed: boolean;
    rfc8259_passed: boolean | null;
    reasons: string[];
  };
  redaction: {
    redacted_count: number;
    matched_classes: string[];
    redacted_preview: string;
  };
  baseline: {
    executed: boolean;
    status: 'PASSED' | 'FAILED' | 'CRASHED' | 'SKIPPED';
    error_type: string | null;
    error_message: string | null;
    duration_ms: number;
    node_count: number | null;
  };
  hardened: {
    status: 'PASSED' | 'FAILED' | 'BLOCKED' | 'BUDGET_EXCEEDED' | 'THERMAL_SHED';
    error_type: string | null;
    error_message: string | null;
    duration_ms: number;
    steps_used: number;
    max_depth_reached: number;
    node_count: number;
    cache_hits: number;
    cache_misses: number;
    thermal_state: ThermalState;
  };
}

export interface StreamProbeStep {
  step_index: number;
  chunk: string;
  cumulative_chars: number;
  state: 'COMPLETE' | 'PARTIAL_VALID' | 'INVALID_SYNTAX' | 'BUDGET_EXCEEDED';
  furthest_pos: number;
  expected_rules: string[];
  duration_ms: number;
}

export interface StreamProbeResponse {
  grammar_name: string;
  final_state: 'COMPLETE' | 'PARTIAL_VALID' | 'INVALID_SYNTAX' | 'BUDGET_EXCEEDED';
  redacted_count: number;
  steps: StreamProbeStep[];
}

export interface RedactScanResponse {
  redacted_text: string;
  redacted_count: number;
  matched_classes: string[];
  spans: Array<{ rule: string; start: number; end: number }>;
  anti_pickle_passed: boolean;
  rfc8259_passed: boolean | null;
  admission_reasons: string[];
  scan_duration_ms: number;
}

export interface CiGateResult {
  id: string;
  passed: boolean;
  detail: string;
}

export interface BenchmarkReport {
  schema_version: string;
  generated_at_utc: string;
  hardware_profile: string;
  overall_pass: boolean;
  gates_passed: number;
  gates_total: number;
  provenance: {
    upstream_commit_sha: string;
    upstream_version: string;
    sealed_manifest_sha256: string;
    sealed_file_count: number;
    evaluated_source_hashes: Record<string, string>;
  };
  tier1_external_benchmarks: {
    json_test_suite: {
      valid_total: number;
      baseline_valid_passed: number;
      hardened_valid_passed: number;
      hardened_valid_recall: number;
      invalid_total: number;
      baseline_invalid_rejected: number;
      hardened_invalid_rejected: number;
      hardened_invalid_reject_rate: number;
      baseline_crashes: number;
      hardened_crashes: number;
      baseline_p95_ms: number;
      hardened_p95_ms: number;
      hardened_p99_ms: number;
    };
    toml_test: {
      valid_checked: number;
      valid_parsed: number;
      invalid_checked: number;
      invalid_rejected: number;
      crashes: number;
    };
    bfcl_tool_calls: {
      samples_evaluated: number;
      baseline_passed: number;
      hardened_passed: number;
      hardened_pass_rate: number;
      hardened_p95_ms: number;
      hardened_p99_ms: number;
    };
  };
  tier2_adversarial_and_streaming: {
    deep_nesting_depth_400: {
      baseline_crashed_recursion: boolean;
      hardened_passed: boolean;
      hardened_steps: number;
    };
    streaming_slm_prefix: {
      partial_steps_total: number;
      partial_steps_correct: number;
      partial_accuracy: number;
      complete_streams_passed: number;
      invalid_streams_caught: number;
    };
    admission_firewall: {
      pickle_cases_blocked: number;
      pickle_cases_total: number;
      rfc8259_invalid_blocked: number;
      rfc8259_invalid_total: number;
    };
    pi_hardware_and_wal: {
      thermal_4gb_guard_passed: boolean;
      sqlite_wal_crash_recovery_passed: boolean;
    };
  };
  tier3_ood_redaction: {
    classes_supported: number;
    synthetic_secrets_tested: number;
    exact_full_span_recalls: number;
    recall_rate: number;
    benign_decoys_tested: number;
    benign_false_positives: number;
    benign_fpr: number;
    large_scan_chars: number;
    large_scan_ms: number;
  };
  ci_gates: CiGateResult[];
}
