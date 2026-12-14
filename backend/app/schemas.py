"""Strict Pydantic v2 request/response schemas matching docs/API_CONTRACT.md."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field


class ErrorResponse(BaseModel):
    detail: str


class HealthResponse(BaseModel):
    status: Literal["ok"]
    engine: str
    upstream_version: str


class SqliteWalStatus(BaseModel):
    journal_mode: str
    synchronous: int
    integrity: str
    grammars_count: int
    audit_events_count: int


class TelemetryResponse(BaseModel):
    hardware_target: str
    ram_cap_mb: int
    rss_budget_mb: int
    current_rss_mb: float
    temperature_c: float
    thermal_state: Literal["NORMAL", "THROTTLED", "SHED"]
    packrat_cache_cap: int
    sqlite_wal_status: SqliteWalStatus
    upstream_baseline_verified: bool
    upstream_commit_sha: str


class GrammarRecord(BaseModel):
    name: str
    title: str
    category: Literal["builtin", "custom"]
    description: str
    rules_text: str
    default_rule: str
    rule_count: int
    sha256: str


class GrammarListResponse(BaseModel):
    grammars: list[GrammarRecord]


class GrammarCreateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=64, pattern=r"^[a-z][a-z0-9_]{1,63}$")
    title: str = Field(min_length=2, max_length=120)
    description: str = Field(min_length=2, max_length=400)
    rules_text: str = Field(min_length=3, max_length=32768)


class ParseCompareRequest(BaseModel):
    grammar_name: str = Field(default="json_tool_call", min_length=1, max_length=64)
    custom_rules: str | None = Field(default=None, max_length=32768)
    payload: str = Field(min_length=0, max_length=262144)
    run_baseline: bool = True
    strict_rfc8259: bool = True
    redact_secrets: bool = True
    max_depth: int = Field(default=128, ge=4, le=1024)
    max_steps: int = Field(default=250000, ge=100, le=2000000)
    max_nodes: int = Field(default=50000, ge=50, le=500000)
    regex_timeout_s: float = Field(default=0.05, ge=0.001, le=2.0)
    simulated_temp_c: float | None = Field(default=None, ge=0.0, le=125.0)
    simulated_rss_mb: float | None = Field(default=None, ge=1.0, le=16384.0)
    enforce_http_503: bool = False


class AdmissionResult(BaseModel):
    anti_pickle_passed: bool
    rfc8259_passed: bool | None
    reasons: list[str]


class RedactionSummary(BaseModel):
    redacted_count: int
    matched_classes: list[str]
    redacted_preview: str


class BaselineParseOutcome(BaseModel):
    executed: bool
    status: Literal["PASSED", "FAILED", "CRASHED", "SKIPPED"]
    error_type: str | None
    error_message: str | None
    duration_ms: float
    node_count: int | None


class HardenedParseOutcome(BaseModel):
    status: Literal["PASSED", "FAILED", "BLOCKED", "BUDGET_EXCEEDED", "THERMAL_SHED"]
    error_type: str | None
    error_message: str | None
    duration_ms: float
    steps_used: int
    max_depth_reached: int
    node_count: int
    cache_hits: int
    cache_misses: int
    thermal_state: Literal["NORMAL", "THROTTLED", "SHED"]


class ParseCompareResponse(BaseModel):
    request_id: str
    grammar_name: str
    admission: AdmissionResult
    redaction: RedactionSummary
    baseline: BaselineParseOutcome
    hardened: HardenedParseOutcome


class StreamProbeRequest(BaseModel):
    grammar_name: str = Field(default="json_tool_call", min_length=1, max_length=64)
    custom_rules: str | None = Field(default=None, max_length=32768)
    chunks: list[str] = Field(min_length=1, max_length=512)
    redact_secrets: bool = True
    max_depth: int = Field(default=128, ge=4, le=1024)
    max_steps: int = Field(default=250000, ge=100, le=2000000)


class StreamProbeStep(BaseModel):
    step_index: int
    chunk: str
    cumulative_chars: int
    state: Literal["COMPLETE", "PARTIAL_VALID", "INVALID_SYNTAX", "BUDGET_EXCEEDED"]
    furthest_pos: int
    expected_rules: list[str]
    duration_ms: float


class StreamProbeResponse(BaseModel):
    grammar_name: str
    final_state: Literal["COMPLETE", "PARTIAL_VALID", "INVALID_SYNTAX", "BUDGET_EXCEEDED"]
    redacted_count: int
    steps: list[StreamProbeStep]


class RedactScanRequest(BaseModel):
    text: str = Field(min_length=0, max_length=262144)
    check_rfc8259: bool = False


class RedactSpan(BaseModel):
    rule: str
    start: int
    end: int


class RedactScanResponse(BaseModel):
    redacted_text: str
    redacted_count: int
    matched_classes: list[str]
    spans: list[RedactSpan]
    anti_pickle_passed: bool
    rfc8259_passed: bool | None
    admission_reasons: list[str]
    scan_duration_ms: float


BenchmarkPayload = dict[str, Any]
