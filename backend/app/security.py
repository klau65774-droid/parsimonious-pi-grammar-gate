"""Security firewall: anti-pickle, strict RFC-8259 JSON admission, and 15-class OOD redaction."""

from __future__ import annotations

import base64
import binascii
import json
import math
import time
from dataclasses import dataclass

import regex as re

# 15 distinct OOD credential / secret classes compiled with linear-time bounded patterns.
_REDACTION_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "anthropic_api_key",
        re.compile(r"(?<![A-Za-z0-9_-])sk-ant-(?:api\d+-)?[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])"),
    ),
    (
        "openai_api_key",
        re.compile(
            r"(?<![A-Za-z0-9_-])sk-(?!ant-)(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])"
        ),
    ),
    (
        "google_api_key",
        re.compile(r"(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9_-])"),
    ),
    (
        "github_pat",
        re.compile(
            r"(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{22,})(?![A-Za-z0-9_])"
        ),
    ),
    (
        "aws_access_key",
        re.compile(r"(?<![A-Za-z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9])"),
    ),
    (
        "slack_token",
        re.compile(r"(?<![A-Za-z0-9-])xox[baprs]-[0-9A-Za-z-]{16,}(?![A-Za-z0-9-])"),
    ),
    (
        "stripe_secret_key",
        re.compile(r"(?<![A-Za-z0-9_])[sr]k_(?:live|test)_[0-9A-Za-z]{16,}(?![A-Za-z0-9_])"),
    ),
    (
        "huggingface_token",
        re.compile(r"(?<![A-Za-z0-9_])hf_[A-Za-z0-9]{20,}(?![A-Za-z0-9_])"),
    ),
    (
        "pypi_token",
        re.compile(r"(?<![A-Za-z0-9_-])pypi-[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])"),
    ),
    (
        "npm_token",
        re.compile(r"(?<![A-Za-z0-9_])npm_[A-Za-z0-9]{20,}(?![A-Za-z0-9_])"),
    ),
    (
        "telegram_bot_token",
        re.compile(r"(?<![0-9A-Za-z_:])\d{8,11}:AA[A-Za-z0-9_-]{30,36}(?![A-Za-z0-9_-])"),
    ),
    (
        "jwt_token",
        re.compile(
            r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{12,}(?![A-Za-z0-9_-])"
        ),
    ),
    (
        "private_key_block",
        re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----"
            r"[\s\S]*?(?:-----END "
            r"(?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----|\Z)"
        ),
    ),
    (
        "dsn_credential",
        re.compile(
            r"(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps)"
            r"://[^\s/'\":@]*:[^\s/@]+@[^\s/'\"`]+"
        ),
    ),
    (
        "http_auth_header",
        re.compile(
            r"(?i)(?<=\bAuthorization[\"']?\s*[:=]\s*[\"']?)"
            r"(?:Bearer\s+[A-Za-z0-9._~+/=-]{16,}|Basic\s+[A-Za-z0-9+/=]{12,})"
            r"(?![A-Za-z0-9._~+/=-])"
        ),
    ),
)

REDACTION_CLASSES: tuple[str, ...] = tuple(name for name, _ in _REDACTION_RULES)

_PICKLE_BINARY_PREFIXES: tuple[str, ...] = (
    "\x80\x02",
    "\x80\x03",
    "\x80\x04",
    "\x80\x05",
    "gASV",
    "gAN",
    "gAQC",
)

_PICKLE_TEXT_PATTERN = re.compile(
    r"(?:^|\n|\()c[A-Za-z_][A-Za-z0-9_.]*\r?\n[A-Za-z_][A-Za-z0-9_.]*\r?\n"
)


@dataclass(frozen=True)
class RedactionHit:
    rule: str
    start: int
    end: int


@dataclass(frozen=True)
class RedactionResult:
    redacted_text: str
    redacted_count: int
    matched_classes: list[str]
    spans: list[RedactionHit]
    duration_ms: float


@dataclass(frozen=True)
class AdmissionCheckResult:
    anti_pickle_passed: bool
    rfc8259_passed: bool | None
    reasons: list[str]


def redact_secrets(text: str, timeout_s: float = 0.05) -> RedactionResult:
    """Apply 15-class OOD secret redaction with exact full-span replacement."""
    t0 = time.perf_counter()
    if not text:
        return RedactionResult(
            redacted_text=text,
            redacted_count=0,
            matched_classes=[],
            spans=[],
            duration_ms=0.0,
        )

    raw_hits: list[RedactionHit] = []
    for rule_name, pattern in _REDACTION_RULES:
        for m in pattern.finditer(text, timeout=timeout_s):
            raw_hits.append(RedactionHit(rule=rule_name, start=m.start(), end=m.end()))

    if not raw_hits:
        dt = (time.perf_counter() - t0) * 1000.0
        return RedactionResult(
            redacted_text=text,
            redacted_count=0,
            matched_classes=[],
            spans=[],
            duration_ms=round(dt, 4),
        )

    # Sort by start ascending, then longer span first, so nested/overlapping matches
    # (e.g. Authorization: Bearer eyJ...) are merged cleanly under outer/primary rule.
    raw_hits.sort(key=lambda h: (h.start, -(h.end - h.start)))
    merged: list[RedactionHit] = []
    for hit in raw_hits:
        if not merged or hit.start >= merged[-1].end:
            merged.append(hit)
        elif hit.end > merged[-1].end:
            outer = merged[-1]
            merged[-1] = RedactionHit(outer.rule, outer.start, hit.end)

    out_parts: list[str] = []
    cursor = 0
    seen_classes: list[str] = []
    for hit in merged:
        out_parts.append(text[cursor : hit.start])
        out_parts.append(f"[REDACTED:{hit.rule}]")
        cursor = hit.end
        if hit.rule not in seen_classes:
            seen_classes.append(hit.rule)
    out_parts.append(text[cursor:])

    dt = (time.perf_counter() - t0) * 1000.0
    return RedactionResult(
        redacted_text="".join(out_parts),
        redacted_count=len(merged),
        matched_classes=seen_classes,
        spans=merged,
        duration_ms=round(dt, 4),
    )


def check_anti_pickle(payload: str) -> tuple[bool, list[str]]:
    """Reject raw or base64-encoded Python pickle byte/opcode streams."""
    reasons: list[str] = []
    if "\x00" in payload:
        reasons.append("NUL byte rejected by admission firewall")
    stripped = payload.lstrip().lstrip("\ufeff \t\r\n\v\f").lstrip()
    # Inspect only signatures. Never instantiate a deserializer.
    candidate = stripped
    if stripped.startswith(("g", "Y", "K")):
        compact = "".join(stripped.split())
        try:
            raw = base64.b64decode(compact + "===", altchars=b"-_")
            candidate = raw.decode("latin-1")
        except (ValueError, binascii.Error):
            pass
    if (
        payload.lstrip().startswith(_PICKLE_BINARY_PREFIXES)
        or stripped.startswith(_PICKLE_BINARY_PREFIXES)
        or candidate.startswith(_PICKLE_BINARY_PREFIXES)
    ):
        reasons.append("Pickle opcode or base64 pickle header rejected")
    if _PICKLE_TEXT_PATTERN.search(stripped) or _PICKLE_TEXT_PATTERN.search(candidate):
        reasons.append("Pickle protocol-0 GLOBAL opcode rejected")
    return (len(reasons) == 0), reasons


def _no_duplicate_keys_hook(pairs: list[tuple[str, object]]) -> dict[str, object]:
    obj: dict[str, object] = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError("Duplicate JSON object key rejected")
        obj[k] = v
    return obj


def _reject_nonfinite_constant(token: str) -> object:
    raise ValueError(f"Non-RFC-8259 numeric constant rejected: {token}")


def _has_surrogate(value: str) -> bool:
    return not value.isascii() and re.search(r"[\ud800-\udfff]", value) is not None


def validate_strict_rfc8259(payload: str, max_depth: int = 128) -> tuple[bool, list[str]]:
    """Enforce strict RFC-8259 JSON admission (rejects NaN, Infinity, duplicate keys)."""
    reasons: list[str] = []
    if "\x00" in payload:
        reasons.append("NUL byte not permitted in RFC-8259 JSON")
        return False, reasons
    if payload.startswith("\ufeff"):
        reasons.append("UTF-8 BOM rejected under strict RFC-8259 admission")
        return False, reasons

    try:
        parsed = json.loads(
            payload,
            parse_constant=_reject_nonfinite_constant,
            object_pairs_hook=_no_duplicate_keys_hook,
        )
    except RecursionError:
        reasons.append("JSON nesting depth exceeds Python stack limit")
        return False, reasons
    except ValueError as exc:
        reasons.append(f"RFC-8259 violation: {exc}")
        return False, reasons

    # Iterative depth + finite-float verification
    stack: list[tuple[object, int]] = [(parsed, 1)]
    while stack:
        node, depth = stack.pop()
        if depth > max_depth:
            reasons.append(f"JSON nesting depth {depth} exceeds budget max_depth={max_depth}")
            return False, reasons
        if isinstance(node, float) and not math.isfinite(node):
            reasons.append("Non-finite float rejected")
            return False, reasons
        if isinstance(node, dict) and any(_has_surrogate(k) for k in node):
            return False, ["Unpaired surrogate in JSON key"]
        if isinstance(node, str) and _has_surrogate(node):
            return False, ["Unpaired surrogate in JSON string"]
        if isinstance(node, (dict, list)):
            for child in node.values() if isinstance(node, dict) else node:
                if isinstance(child, (dict, list, float, str)):
                    stack.append((child, depth + int(not isinstance(child, str))))

    return True, reasons


def run_admission_checks(
    payload: str,
    *,
    check_rfc8259: bool,
    max_input_bytes: int,
    max_depth: int,
) -> AdmissionCheckResult:
    """Run anti-pickle, payload byte-cap, and optional strict RFC-8259 admission checks."""
    reasons: list[str] = []
    payload_bytes = len(payload.encode("utf-8", errors="replace"))
    if payload_bytes > max_input_bytes:
        reasons.append(
            f"Input size {payload_bytes} bytes exceeds cap {max_input_bytes} bytes"
        )

    anti_pickle_ok, pickle_reasons = check_anti_pickle(payload)
    reasons.extend(pickle_reasons)

    rfc_ok: bool | None = None
    if check_rfc8259:
        rfc_ok, rfc_reasons = validate_strict_rfc8259(payload, max_depth=max_depth)
        reasons.extend(rfc_reasons)

    return AdmissionCheckResult(
        anti_pickle_passed=anti_pickle_ok,
        rfc8259_passed=rfc_ok,
        reasons=reasons,
    )
