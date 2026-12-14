"""Dual execution engine: unmodified upstream baseline + hardened iterative PEG VM."""

from __future__ import annotations

import sys
import time
import uuid
from collections import OrderedDict
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import regex as regex_lib

from backend.app.config import Settings
from backend.app.governor import evaluate_governor, verify_upstream_baseline
from backend.app.grammar_validation import reject_left_recursion, validate_literals
from backend.app.grammars import builtin_grammars
from backend.app.schemas import (
    AdmissionResult,
    BaselineParseOutcome,
    HardenedParseOutcome,
    ParseCompareResponse,
    RedactionSummary,
    StreamProbeResponse,
    StreamProbeStep,
)
from backend.app.security import (
    check_anti_pickle,
    redact_secrets,
    run_admission_checks,
    validate_strict_rfc8259,
)
from backend.app.store import GrammarAuditStore

StreamState = Literal["COMPLETE", "PARTIAL_VALID", "INVALID_SYNTAX", "BUDGET_EXCEEDED"]


class BudgetExceededError(Exception):
    """Raised when deterministic depth, step, node, or regex timeout budgets are exceeded."""

    def __init__(self, reason_code: str, message: str) -> None:
        super().__init__(message)
        self.reason_code = reason_code


class _UpstreamFacade:
    """Lazy loader for unmodified backend/upstream_baseline/parsimonious without writing .pyc."""

    def __init__(self, baseline_dir: Path) -> None:
        self._baseline_dir = baseline_dir
        self._grammar_cls: Any = None
        self._parse_error_cls: Any = None
        self._incomplete_error_cls: Any = None
        self._left_recursion_cls: Any = None

    def _ensure_loaded(self) -> None:
        if self._grammar_cls is not None:
            return
        if not verify_upstream_baseline(self._baseline_dir).verified:
            raise RuntimeError("Baseline integrity check failed")
        prev_dont_write = sys.dont_write_bytecode
        sys.dont_write_bytecode = True
        baseline_str = str(self._baseline_dir)
        inserted = False
        try:
            if baseline_str not in sys.path:
                sys.path.insert(0, baseline_str)
                inserted = True
            from parsimonious import grammar as module
            from parsimonious.exceptions import (
                IncompleteParseError,
                LeftRecursionError,
                ParseError,
            )
            from parsimonious.grammar import Grammar

            if Path(module.__file__).resolve().parent != (
                self._baseline_dir / "parsimonious"
            ).resolve():
                raise RuntimeError("Unexpected grammar module")

            self._grammar_cls = Grammar
            self._parse_error_cls = ParseError
            self._incomplete_error_cls = IncompleteParseError
            self._left_recursion_cls = LeftRecursionError
        finally:
            sys.dont_write_bytecode = prev_dont_write
            if inserted and baseline_str in sys.path:
                sys.path.remove(baseline_str)

    def compile_grammar(self, rules_text: str) -> Any:
        self._ensure_loaded()
        return self._grammar_cls(rules_text)

    @property
    def exceptions(self) -> tuple[Any, Any, Any]:
        self._ensure_loaded()
        return (
            self._parse_error_cls,
            self._incomplete_error_cls,
            self._left_recursion_cls,
        )


@dataclass
class _Frame:
    expr: Any
    start_pos: int
    depth: int
    nest_depth: int
    rule_name: str
    phase: int = 0
    idx: int = 0
    cur_pos: int = 0
    acc_nodes: int = 1
    count: int = 0


@dataclass(frozen=True)
class HardenedMatchResult:
    matched: bool
    full_match: bool
    end_pos: int
    steps_used: int
    max_depth_reached: int
    node_count: int
    cache_hits: int
    cache_misses: int
    furthest_pos: int
    saw_eof_partial: bool
    expected_rules: list[str]
    error_type: str | None = None
    error_message: str | None = None


def _count_tree_nodes_iterative(root: Any) -> int:
    count = 0
    stack = [root]
    while stack:
        node = stack.pop()
        count += 1
        children = getattr(node, "children", None)
        if children:
            stack.extend(children)
    return count


def _safe_compile_regex(expr: Any) -> regex_lib.Pattern[str]:
    re_obj = getattr(expr, "re", None)
    if re_obj is None:
        raise ValueError("Regex expression missing compiled pattern")
    if isinstance(re_obj, regex_lib.Pattern):
        return re_obj
    return regex_lib.compile(re_obj.pattern, re_obj.flags)


def run_hardened_peg(
    root_expr: Any,
    text: str,
    *,
    max_depth: int,
    max_steps: int,
    max_nodes: int,
    regex_timeout_s: float,
    cache_cap: int,
    prefix_mode: bool = False,
) -> HardenedMatchResult:
    """Execute a PEG expression iteratively with explicit stack, LRU cache, and DoS caps."""
    cache: OrderedDict[tuple[int, int], tuple[int, int] | None] = OrderedDict()
    in_progress: set[tuple[int, int]] = set()
    active_expr_counts: dict[int, int] = {}
    regex_cache: dict[int, regex_lib.Pattern[str]] = {}

    steps_used = 0
    max_depth_reached = 0
    cache_hits = 0
    cache_misses = 0
    furthest_pos = 0
    saw_eof_partial = False
    expected_rules: list[str] = []
    max_frame_depth = max(2048, max_depth * 12)

    def record_failure(pos: int, rule_name: str, expr: Any) -> None:
        nonlocal furthest_pos, expected_rules
        label = rule_name or getattr(expr, "name", "") or type(expr).__name__
        if pos > furthest_pos:
            furthest_pos = pos
            expected_rules = [label] if label else []
        elif (
            pos == furthest_pos
            and label
            and label not in expected_rules
            and len(expected_rules) < 6
        ):
            expected_rules.append(label)

    def cache_get(key: tuple[int, int]) -> tuple[bool, tuple[int, int] | None]:
        nonlocal cache_hits
        if cache_cap <= 0:
            return False, None
        if key in cache:
            cache.move_to_end(key)
            cache_hits += 1
            return True, cache[key]
        return False, None

    def cache_put(key: tuple[int, int], value: tuple[int, int] | None) -> None:
        if cache_cap <= 0:
            return
        cache[key] = value
        cache.move_to_end(key)
        if len(cache) > cache_cap:
            cache.popitem(last=False)

    def push_frame(expr_obj: Any, start_p: int, parent_frame: _Frame, rule_lbl: str) -> None:
        eid = id(expr_obj)
        if getattr(expr_obj, "name", ""):
            reentry_count = active_expr_counts.get(eid, 0) + 1
            next_nest = max(parent_frame.nest_depth, reentry_count)
        else:
            next_nest = parent_frame.nest_depth
        stack.append(
            _Frame(
                expr=expr_obj,
                start_pos=start_p,
                depth=parent_frame.depth + 1,
                nest_depth=next_nest,
                rule_name=rule_lbl,
                cur_pos=start_p,
            )
        )

    def pop_active_frame(expr_obj: Any, key_tuple: tuple[int, int], is_compound: bool) -> None:
        if is_compound:
            in_progress.discard(key_tuple)
            eid = id(expr_obj)
            cnt = active_expr_counts.get(eid, 0)
            if cnt <= 1:
                active_expr_counts.pop(eid, None)
            else:
                active_expr_counts[eid] = cnt - 1
        stack.pop()

    root_rule = getattr(root_expr, "name", "") or "root"
    stack: list[_Frame] = [
        _Frame(
            expr=root_expr,
            start_pos=0,
            depth=1,
            nest_depth=1,
            rule_name=root_rule,
            cur_pos=0,
        )
    ]
    last_result: tuple[int, int] | None = None
    has_child_result = False

    try:
        while stack:
            frame = stack[-1]
            expr = frame.expr
            pos = frame.start_pos
            key = (id(expr), pos)

            if frame.phase == 0:
                steps_used += 1
                if steps_used > max_steps:
                    raise BudgetExceededError(
                        "BudgetExceededError",
                        f"Step budget exceeded: steps>{max_steps}",
                    )
                if frame.nest_depth > max_depth_reached:
                    max_depth_reached = frame.nest_depth
                if frame.nest_depth > max_depth or frame.depth > max_frame_depth:
                    raise BudgetExceededError(
                        "BudgetExceededError",
                        f"Depth budget exceeded: depth {frame.nest_depth}>{max_depth}",
                    )

                hit, cached_val = cache_get(key)
                if hit:
                    if cached_val is None:
                        record_failure(pos, frame.rule_name, expr)
                    last_result = cached_val
                    has_child_result = True
                    stack.pop()
                    continue

                if key in in_progress:
                    raise BudgetExceededError(
                        "LeftRecursionError",
                        f"Left recursion detected at rule {frame.rule_name or '<anon>'} pos={pos}",
                    )

                cache_misses += 1
                cls_name = type(expr).__name__

                if cls_name == "Literal":
                    lit: str = expr.literal
                    if text.startswith(lit, pos):
                        res: tuple[int, int] | None = (pos + len(lit), 1)
                    else:
                        if prefix_mode and pos <= len(text) and (len(text) - pos) < len(lit):
                            if lit.startswith(text[pos:]):
                                saw_eof_partial = True
                                record_failure(len(text), frame.rule_name or repr(lit), expr)
                        record_failure(pos, frame.rule_name or repr(lit), expr)
                        res = None
                    cache_put(key, res)
                    last_result = res
                    has_child_result = True
                    stack.pop()
                    continue

                if cls_name == "Regex":
                    pat = regex_cache.get(id(expr))
                    if pat is None:
                        pat = _safe_compile_regex(expr)
                        regex_cache[id(expr)] = pat
                    try:
                        m = pat.match(text, pos, timeout=regex_timeout_s)
                    except TimeoutError as exc:
                        raise BudgetExceededError(
                            "RegexTimeoutError",
                            f"Regex match exceeded timeout {regex_timeout_s:.3f}s",
                        ) from exc

                    if m is not None:
                        res = (m.end(), 1)
                    else:
                        if prefix_mode and pos <= len(text):
                            try:
                                pm = pat.match(
                                    text, pos, partial=True, timeout=regex_timeout_s
                                )
                            except TimeoutError as exc:
                                raise BudgetExceededError(
                                    "RegexTimeoutError",
                                    f"Regex partial match exceeded timeout {regex_timeout_s:.3f}s",
                                ) from exc
                            if pm is not None and (pm.partial or pm.end() == len(text)):
                                saw_eof_partial = True
                                record_failure(len(text), frame.rule_name, expr)
                        record_failure(pos, frame.rule_name, expr)
                        res = None
                    cache_put(key, res)
                    last_result = res
                    has_child_result = True
                    stack.pop()
                    continue

                # Compound expression: enter active evaluation
                in_progress.add(key)
                active_expr_counts[id(expr)] = active_expr_counts.get(id(expr), 0) + 1
                frame.phase = 1
                frame.cur_pos = pos
                has_child_result = False

            # Compound expression active state
            cls_name = type(expr).__name__
            active_rule = getattr(expr, "name", "") or frame.rule_name

            if cls_name == "Sequence":
                members = expr.members
                if has_child_result:
                    has_child_result = False
                    if last_result is None:
                        cache_put(key, None)
                        record_failure(frame.cur_pos, active_rule, expr)
                        last_result = None
                        has_child_result = True
                        pop_active_frame(expr, key, True)
                        continue
                    end_p, child_n = last_result
                    frame.cur_pos = end_p
                    frame.acc_nodes += child_n
                    if frame.acc_nodes > max_nodes:
                        raise BudgetExceededError(
                            "BudgetExceededError",
                            f"Node budget exceeded: nodes>{max_nodes}",
                        )
                    frame.idx += 1

                if frame.idx >= len(members):
                    res = (frame.cur_pos, frame.acc_nodes)
                    cache_put(key, res)
                    last_result = res
                    has_child_result = True
                    pop_active_frame(expr, key, True)
                    continue

                child_expr = members[frame.idx]
                child_rule = getattr(child_expr, "name", "") or active_rule
                push_frame(child_expr, frame.cur_pos, frame, child_rule)
                continue

            if cls_name == "OneOf":
                members = expr.members
                if has_child_result:
                    has_child_result = False
                    if last_result is not None:
                        end_p, child_n = last_result
                        total_n = 1 + child_n
                        if total_n > max_nodes:
                            raise BudgetExceededError(
                                "BudgetExceededError",
                                f"Node budget exceeded: nodes>{max_nodes}",
                            )
                        res = (end_p, total_n)
                        cache_put(key, res)
                        last_result = res
                        has_child_result = True
                        pop_active_frame(expr, key, True)
                        continue
                    frame.idx += 1

                if frame.idx >= len(members):
                    cache_put(key, None)
                    record_failure(pos, active_rule, expr)
                    last_result = None
                    has_child_result = True
                    pop_active_frame(expr, key, True)
                    continue

                child_expr = members[frame.idx]
                child_rule = getattr(child_expr, "name", "") or active_rule
                push_frame(child_expr, pos, frame, child_rule)
                continue

            if cls_name == "Lookahead":
                if has_child_result:
                    has_child_result = False
                    matched_flag = (last_result is None) == bool(expr.negativity)
                    res = (pos, 1) if matched_flag else None
                    if res is None:
                        record_failure(pos, active_rule, expr)
                    cache_put(key, res)
                    last_result = res
                    has_child_result = True
                    pop_active_frame(expr, key, True)
                    continue

                child_expr = expr.members[0]
                child_rule = getattr(child_expr, "name", "") or active_rule
                push_frame(child_expr, pos, frame, child_rule)
                continue

            if cls_name == "Quantifier":
                q_min = int(expr.min)
                q_max = expr.max
                if has_child_result:
                    has_child_result = False
                    if last_result is None:
                        res = (frame.cur_pos, frame.acc_nodes) if frame.count >= q_min else None
                        if res is None:
                            record_failure(frame.cur_pos, active_rule, expr)
                        cache_put(key, res)
                        last_result = res
                        has_child_result = True
                        pop_active_frame(expr, key, True)
                        continue

                    end_p, child_n = last_result
                    frame.count += 1
                    frame.acc_nodes += child_n
                    if frame.acc_nodes > max_nodes:
                        raise BudgetExceededError(
                            "BudgetExceededError",
                            f"Node budget exceeded: nodes>{max_nodes}",
                        )
                    step_len = end_p - frame.cur_pos
                    frame.cur_pos = end_p
                    if frame.count >= q_min and step_len == 0:
                        res = (frame.cur_pos, frame.acc_nodes)
                        cache_put(key, res)
                        last_result = res
                        has_child_result = True
                        pop_active_frame(expr, key, True)
                        continue

                if frame.cur_pos < len(text) and frame.count < q_max:
                    child_expr = expr.members[0]
                    child_rule = getattr(child_expr, "name", "") or active_rule
                    push_frame(child_expr, frame.cur_pos, frame, child_rule)
                    continue

                res = (frame.cur_pos, frame.acc_nodes) if frame.count >= q_min else None
                if res is None:
                    record_failure(frame.cur_pos, active_rule, expr)
                cache_put(key, res)
                last_result = res
                has_child_result = True
                pop_active_frame(expr, key, True)
                continue

            raise BudgetExceededError(
                "UnsupportedExpressionError",
                f"Unsupported expression type: {cls_name}",
            )

        if last_result is None:
            return HardenedMatchResult(
                matched=False,
                full_match=False,
                end_pos=0,
                steps_used=steps_used,
                max_depth_reached=max_depth_reached,
                node_count=0,
                cache_hits=cache_hits,
                cache_misses=cache_misses,
                furthest_pos=furthest_pos,
                saw_eof_partial=saw_eof_partial,
                expected_rules=expected_rules,
                error_type="ParseError",
                error_message=f"Syntax mismatch at byte/char offset {furthest_pos}",
            )

        end_pos, node_count = last_result
        full_match = end_pos == len(text)
        if not full_match:
            record_failure(end_pos, root_rule, root_expr)
            return HardenedMatchResult(
                matched=True,
                full_match=False,
                end_pos=end_pos,
                steps_used=steps_used,
                max_depth_reached=max_depth_reached,
                node_count=node_count,
                cache_hits=cache_hits,
                cache_misses=cache_misses,
                furthest_pos=max(furthest_pos, end_pos),
                saw_eof_partial=saw_eof_partial,
                expected_rules=expected_rules,
                error_type="IncompleteParseError",
                error_message=(
                    f"Matched {end_pos} of {len(text)} chars; trailing content at offset {end_pos}"
                ),
            )

        return HardenedMatchResult(
            matched=True,
            full_match=True,
            end_pos=end_pos,
            steps_used=steps_used,
            max_depth_reached=max_depth_reached,
            node_count=node_count,
            cache_hits=cache_hits,
            cache_misses=cache_misses,
            furthest_pos=end_pos,
            saw_eof_partial=False,
            expected_rules=[],
        )
    except BudgetExceededError as exc:
        return HardenedMatchResult(
            matched=False,
            full_match=False,
            end_pos=0,
            steps_used=steps_used,
            max_depth_reached=max_depth_reached,
            node_count=0,
            cache_hits=cache_hits,
            cache_misses=cache_misses,
            furthest_pos=furthest_pos,
            saw_eof_partial=False,
            expected_rules=expected_rules,
            error_type=exc.reason_code,
            error_message=str(exc),
        )


def _redact_chunks(chunks: list[str]) -> tuple[list[str], list[int]]:
    """Project union spans onto the original chunk boundaries without copying raw tails."""
    redaction = redact_secrets("".join(chunks))
    safe_chunks = list(chunks)
    offset = 0
    hit_index = 0
    for index, chunk in enumerate(chunks):
        end = offset + len(chunk)
        parts = []
        cursor = offset
        while hit_index < len(redaction.spans):
            hit = redaction.spans[hit_index]
            if hit.start >= end:
                break
            if hit.start >= offset:
                parts.append(chunk[cursor - offset : hit.start - offset])
                parts.append(f"[REDACTED:{hit.rule}]")
            cursor = min(end, hit.end)
            if hit.end > end:
                break
            hit_index += 1
        parts.append(chunk[cursor - offset :])
        safe_chunks[index] = "".join(parts)
        offset = end

    return safe_chunks, [hit.start for hit in redaction.spans]


class GrammarGateService:
    """Orchestrates baseline replay, hardened PEG execution, streaming probes, and WAL audits."""

    def __init__(self, settings: Settings, store: GrammarAuditStore) -> None:
        self.settings = settings
        self.store = store
        self._upstream = _UpstreamFacade(settings.upstream_baseline_dir)
        self._trusted_rules = {g.rules_text for g in builtin_grammars()}
        self._compiled_cache: OrderedDict[str, Any] = OrderedDict()

    def compile_cached(self, rules_text: str) -> Any:
        if rules_text in self._compiled_cache:
            self._compiled_cache.move_to_end(rules_text)
            return self._compiled_cache[rules_text]
        if len(rules_text.encode()) > 32768:
            raise ValueError("Grammar exceeds 32 KiB")
        self._upstream._ensure_loaded()
        try:
            if rules_text not in self._trusted_rules:
                from parsimonious.grammar import rule_grammar

                validate_literals(rule_grammar.parse(rules_text))
            grammar = self._upstream.compile_grammar(rules_text)
            if getattr(grammar, "default_rule", None) is None:
                raise ValueError("Missing default rule")
            if rules_text not in self._trusted_rules:
                reject_left_recursion(grammar)
        except Exception as exc:
            raise ValueError("Invalid or unsafe PEG grammar") from exc
        self._compiled_cache[rules_text] = grammar
        if len(self._compiled_cache) > 64:
            self._compiled_cache.popitem(last=False)
        return grammar

    def resolve_grammar(
        self, grammar_name: str, custom_rules: str | None
    ) -> tuple[str, Any]:
        if custom_rules is not None:
            return "custom_inline", self.compile_cached(custom_rules)
        rec = self.store.get_grammar(grammar_name)
        if rec is None:
            raise KeyError("Unknown grammar")
        return rec.name, self.compile_cached(rec.rules_text)

    def run_baseline(self, grammar: Any, payload: str, *, enabled: bool) -> BaselineParseOutcome:
        if not enabled:
            return BaselineParseOutcome(
                executed=False,
                status="SKIPPED",
                error_type=None,
                error_message=None,
                duration_ms=0.0,
                node_count=None,
            )

        parse_err, incomplete_err, left_rec_err = self._upstream.exceptions
        t0 = time.perf_counter()
        try:
            tree = grammar.parse(payload)
            dt = round((time.perf_counter() - t0) * 1000.0, 4)
            return BaselineParseOutcome(
                executed=True,
                status="PASSED",
                error_type=None,
                error_message=None,
                duration_ms=dt,
                node_count=_count_tree_nodes_iterative(tree),
            )
        except RecursionError:
            dt = round((time.perf_counter() - t0) * 1000.0, 4)
            return BaselineParseOutcome(
                executed=True,
                status="CRASHED",
                error_type="RecursionError",
                error_message="Unbounded recursion depth exceeded Python stack limit",
                duration_ms=dt,
                node_count=None,
            )
        except (left_rec_err, incomplete_err, parse_err) as exc:
            dt = round((time.perf_counter() - t0) * 1000.0, 4)
            # Upstream truncates snippets before they can be reliably redacted.
            safe_msg = f"Syntax mismatch at character offset {getattr(exc, 'pos', 0)}"
            return BaselineParseOutcome(
                executed=True,
                status="FAILED",
                error_type=type(exc).__name__,
                error_message=safe_msg,
                duration_ms=dt,
                node_count=None,
            )
        except Exception as exc:
            dt = round((time.perf_counter() - t0) * 1000.0, 4)
            return BaselineParseOutcome(
                executed=True,
                status="CRASHED",
                error_type=type(exc).__name__,
                error_message="Upstream parser failed",
                duration_ms=dt,
                node_count=None,
            )

    def compare(
        self,
        *,
        grammar_name: str,
        custom_rules: str | None,
        payload: str,
        run_baseline: bool,
        strict_rfc8259: bool,
        redact_secrets_flag: bool,
        max_depth: int,
        max_steps: int,
        max_nodes: int,
        regex_timeout_s: float,
        simulated_temp_c: float | None,
        simulated_rss_mb: float | None,
    ) -> tuple[ParseCompareResponse, bool]:
        """Run admission, redaction, thermal guard, baseline, and hardened parser."""
        resolved_name, grammar = self.resolve_grammar(grammar_name, custom_rules)
        request_id = uuid.uuid4().hex[:16]

        gov = evaluate_governor(
            self.settings,
            simulated_temp_c=simulated_temp_c,
            simulated_rss_mb=simulated_rss_mb,
        )

        # Redaction runs before logging or previewing any payload text.
        red_res = (
            redact_secrets(payload)
            if redact_secrets_flag
            else redact_secrets("")
        )
        preview_raw = red_res.redacted_text if redact_secrets_flag else payload
        preview = preview_raw[:240] + ("..." if len(preview_raw) > 240 else "")

        check_rfc = strict_rfc8259 and resolved_name == "json_tool_call"
        adm = run_admission_checks(
            payload,
            check_rfc8259=check_rfc,
            max_input_bytes=self.settings.max_input_bytes,
            max_depth=max_depth,
        )

        if not gov.allow_execution:
            hardened = HardenedParseOutcome(
                status="THERMAL_SHED",
                error_type="ThermalOrMemoryShed",
                error_message=gov.reason,
                duration_ms=0.0,
                steps_used=0,
                max_depth_reached=0,
                node_count=0,
                cache_hits=0,
                cache_misses=0,
                thermal_state=gov.thermal_state,
            )
        elif adm.reasons:
            hardened = HardenedParseOutcome(
                status="BLOCKED",
                error_type="AdmissionBlockedError",
                error_message=adm.reasons[0] if adm.reasons else "Admission policy violation",
                duration_ms=0.0,
                steps_used=0,
                max_depth_reached=0,
                node_count=0,
                cache_hits=0,
                cache_misses=0,
                thermal_state=gov.thermal_state,
            )
        else:
            t0 = time.perf_counter()
            match_res = run_hardened_peg(
                grammar.default_rule,
                payload,
                max_depth=max_depth,
                max_steps=max_steps,
                max_nodes=max_nodes,
                regex_timeout_s=regex_timeout_s,
                cache_cap=gov.packrat_cache_cap,
                prefix_mode=False,
            )
            dt = round((time.perf_counter() - t0) * 1000.0, 4)
            hardened_status: Literal[
                "PASSED", "FAILED", "BLOCKED", "BUDGET_EXCEEDED", "THERMAL_SHED"
            ]
            if match_res.full_match:
                hardened_status = "PASSED"
            elif match_res.error_type in {
                "BudgetExceededError",
                "RegexTimeoutError",
                "LeftRecursionError",
            }:
                hardened_status = "BUDGET_EXCEEDED"
            else:
                hardened_status = "FAILED"

            hardened = HardenedParseOutcome(
                status=hardened_status,
                error_type=match_res.error_type,
                error_message=match_res.error_message,
                duration_ms=dt,
                steps_used=match_res.steps_used,
                max_depth_reached=match_res.max_depth_reached,
                node_count=match_res.node_count,
                cache_hits=match_res.cache_hits,
                cache_misses=match_res.cache_misses,
                thermal_state=gov.thermal_state,
            )

        # Only replay inputs after a bounded parse. A rejected or over-budget
        # request must not trigger the unbounded upstream parser.
        baseline_outcome = self.run_baseline(
            grammar, payload, enabled=run_baseline and hardened.status in {"PASSED", "FAILED"}
        )
        self.store.record_audit(
            request_id=request_id,
            grammar_name=resolved_name,
            hardened_status=hardened.status,
            baseline_status=baseline_outcome.status,
            redacted_count=red_res.redacted_count,
            steps_used=hardened.steps_used,
            duration_ms=hardened.duration_ms,
            thermal_state=gov.thermal_state,
        )

        resp = ParseCompareResponse(
            request_id=request_id,
            grammar_name=resolved_name,
            admission=AdmissionResult(
                anti_pickle_passed=adm.anti_pickle_passed,
                rfc8259_passed=adm.rfc8259_passed,
                reasons=adm.reasons,
            ),
            redaction=RedactionSummary(
                redacted_count=red_res.redacted_count,
                matched_classes=red_res.matched_classes,
                redacted_preview=preview,
            ),
            baseline=baseline_outcome,
            hardened=hardened,
        )
        return resp, not gov.allow_execution

    def stream_probe(
        self,
        *,
        grammar_name: str,
        custom_rules: str | None,
        chunks: list[str],
        redact_secrets_flag: bool,
        max_depth: int,
        max_steps: int,
    ) -> StreamProbeResponse:
        resolved_name, grammar = self.resolve_grammar(grammar_name, custom_rules)
        gov = evaluate_governor(self.settings)
        cache_cap = gov.packrat_cache_cap
        safe_chunks, starts = _redact_chunks(chunks) if redact_secrets_flag else (chunks, [])

        cumulative = ""
        steps: list[StreamProbeStep] = []
        final_state: StreamState = "INVALID_SYNTAX"

        remaining = max_steps
        total_bytes = 0
        for idx, chunk in enumerate(chunks):
            cumulative += chunk
            total_bytes += len(chunk.encode())
            if (
                total_bytes > self.settings.max_input_bytes
                or not gov.allow_execution
                or remaining <= 0
            ):
                steps.append(
                    StreamProbeStep(
                        step_index=idx,
                        chunk=safe_chunks[idx],
                        cumulative_chars=len(cumulative),
                        state="BUDGET_EXCEEDED",
                        furthest_pos=len(cumulative),
                        expected_rules=[],
                        duration_ms=0.0,
                    )
                )
                final_state = "BUDGET_EXCEEDED"
                break

            t0 = time.perf_counter()
            res = run_hardened_peg(
                grammar.default_rule,
                cumulative,
                max_depth=max_depth,
                max_steps=remaining,
                max_nodes=self.settings.max_nodes,
                regex_timeout_s=self.settings.regex_timeout_s,
                cache_cap=cache_cap,
                prefix_mode=True,
            )
            dt = round((time.perf_counter() - t0) * 1000.0, 4)

            remaining -= res.steps_used
            state: StreamState
            if res.full_match:
                valid = check_anti_pickle(cumulative)[0]
                if resolved_name == "json_tool_call":
                    valid = valid and validate_strict_rfc8259(cumulative, max_depth)[0]
                state = "COMPLETE" if valid else "INVALID_SYNTAX"
            elif res.error_type in {
                "BudgetExceededError",
                "RegexTimeoutError",
                "LeftRecursionError",
            }:
                state = "BUDGET_EXCEEDED"
            elif len(cumulative) > 0 and (
                res.saw_eof_partial or res.furthest_pos == len(cumulative)
            ):
                state = "PARTIAL_VALID"
            else:
                state = "INVALID_SYNTAX"

            steps.append(
                StreamProbeStep(
                    step_index=idx,
                    chunk=safe_chunks[idx],
                    cumulative_chars=len(cumulative),
                    state=state,
                    furthest_pos=res.furthest_pos,
                    expected_rules=res.expected_rules,
                    duration_ms=dt,
                )
            )
            final_state = state
            if state == "BUDGET_EXCEEDED":
                break

        red_count = sum(start < len(cumulative) for start in starts)
        return StreamProbeResponse(
            grammar_name=resolved_name,
            final_state=final_state,
            redacted_count=red_count,
            steps=steps,
        )
