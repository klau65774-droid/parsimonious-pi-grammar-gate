"""Curated embedded AI PEG grammars for Raspberry Pi 4B edge workflows."""

from __future__ import annotations

from backend.app.schemas import GrammarRecord
from backend.app.store import compute_rules_sha256

JSON_TOOL_CALL_RULES = r'''
value      = ws core_value ws
core_value = object / array / string / number / bool_null
object     = "{" ws (pair ("," ws pair)*)? "}"
pair       = string ws ":" ws value
array      = "[" ws (value ("," ws value)*)? "]"
string     = ~r'"(?:[^"\\\x00-\x1f]|\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4}))*"'
number     = ~r'-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?(?![.eE0-9])'
bool_null  = "true" / "false" / "null"
ws         = ~r'[ \t\r\n]*'
'''.strip()

EDGE_KV_CONFIG_RULES = r'''
document   = (line newline)* line?
line       = ws (comment / section / kv_pair)? ws
section    = "[" ws key_ident ( "." key_ident )* ws "]"
kv_pair    = key_ident ws "=" ws cfg_value ws comment?
key_ident  = ~r'[A-Za-z_][A-Za-z0-9_.-]*'
cfg_value  = quoted_str / bool_lit / float_lit / int_lit / array_val
quoted_str = ~r'"(?:[^"\\\r\n]|\\.)*"|\'(?:[^\'\\\r\n]|\\.)*\''
bool_lit   = "true" / "false"
float_lit  = ~r'-?\d+\.\d+'
int_lit    = ~r'-?(?:0x[0-9a-fA-F]+|\d+)'
array_val  = "[" ws (cfg_value ("," ws cfg_value)*)? ws "]"
comment    = ~r'#[^\r\n]*'
newline    = ~r'\r?\n'
ws         = ~r'[ \t]*'
'''.strip()

POLICY_EXPR_RULES = r'''
expr       = ws or_expr ws
or_expr    = and_expr (ws "||" ws and_expr)*
and_expr   = cmp_expr (ws "&&" ws cmp_expr)*
cmp_expr   = atom (ws cmp_op ws atom)?
cmp_op     = "==" / "!=" / "<=" / ">=" / "<" / ">"
atom       = "(" ws expr ws ")" / number / string / ident
ident      = ~r'[a-zA-Z_][a-zA-Z0-9_.]*'
number     = ~r'-?\d+(?:\.\d+)?'
string     = ~r'"[^"\\]*"'
ws         = ~r'\s*'
'''.strip()

CRON_SCHEDULE_RULES = r'''
cron_line  = ws field ws_req field ws_req field ws_req field ws_req field ws
field      = range_step / list_item ("," list_item)* / "*"
list_item  = range_expr / step_expr / digits
range_step = range_expr "/" digits
step_expr  = "*" "/" digits
range_expr = digits "-" digits
digits     = ~r'\d{1,4}'
ws_req     = ~r'[ \t]+'
ws         = ~r'[ \t]*'
'''.strip()


def builtin_grammars() -> list[GrammarRecord]:
    """Return built-in edge AI PEG grammars."""
    specs = [
        (
            "json_tool_call",
            "JSON Tool-Call AST",
            "Strict RFC-8259 JSON & LLM function-calling payload grammar",
            JSON_TOOL_CALL_RULES,
            "value",
            9,
        ),
        (
            "edge_kv_config",
            "Edge Config & TOML-Lite DSL",
            "Type-safe edge device & model manifest key-value configuration grammar",
            EDGE_KV_CONFIG_RULES,
            "document",
            14,
        ),
        (
            "policy_expr",
            "Safety Policy Guard Expression",
            "Boolean threshold & sensor policy expression grammar for Pi 4B interlocks",
            POLICY_EXPR_RULES,
            "expr",
            10,
        ),
        (
            "cron_schedule",
            "Edge Cron Inference Schedule",
            "5-field periodic inference & telemetry schedule grammar",
            CRON_SCHEDULE_RULES,
            "cron_line",
            9,
        ),
    ]
    return [
        GrammarRecord(
            name=name,
            title=title,
            category="builtin",
            description=desc,
            rules_text=rules,
            default_rule=default_rule,
            rule_count=rule_count,
            sha256=compute_rules_sha256(rules),
        )
        for name, title, desc, rules, default_rule, rule_count in specs
    ]
