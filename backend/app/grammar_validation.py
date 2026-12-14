"""Precompile safety checks for untrusted, text-only PEG definitions."""

from __future__ import annotations

import ast
import re
from typing import Any

# Custom expressions also reach upstream's unbounded regex matcher. Keep the
# accepted subset auditable: flat branches, no backreferences, one variable
# repetition per branch. Compose richer patterns using PEG sequences.
_TOKEN = re.compile(
    r"\\[^\dkgNKbBG]|"
    r"\[(?:\\.|[^\]\\])+\]|"
    r"\{([0-9]{1,4})(?:,([0-9]{0,4}))?\}|"
    r"[^\\[(){}]"
)


def _validate_pattern(pattern: str) -> None:
    if len(pattern) > 1024:
        raise ValueError("Regex too large")
    pos = 0
    variable = False
    repeatable = False
    while pos < len(pattern):
        token = _TOKEN.match(pattern, pos)
        if not token:
            raise ValueError("Unsafe regex construct")
        part = token[0]
        pos = token.end()
        if part == "|":
            variable = repeatable = False
        elif part in {"*", "+", "?"} or token[1] is not None:
            if not repeatable or max(int(token[1] or 0), int(token[2] or 0)) > 1024:
                raise ValueError("Unsafe regex quantifier")
            if token[1] is None or token[2] is not None:
                if variable:
                    raise ValueError("Ambiguous repeated regex")
                variable = True
            repeatable = False
        else:
            repeatable = True


def validate_literals(tree: Any) -> None:
    """Inspect upstream's parsed rule syntax *before* it compiles any regex."""
    stack = [tree]
    while stack:
        node = stack.pop()
        if node.expr_name == "regex":
            pattern = ast.literal_eval(node.children[1].text)
            if not isinstance(pattern, str) or "x" in node.children[2].text.lower():
                raise ValueError("Unsupported regex syntax")
            _validate_pattern(pattern)
        elif node.expr_name == "spaceless_literal":
            if not isinstance(ast.literal_eval(node.text), str):
                raise ValueError("Expected text literal")
        elif node.expr_name == "quantifier" and node.text.startswith("{"):
            if any(int(n) > 50000 for n in re.findall(r"\d+", node.text.split("}")[0])):
                raise ValueError("Oversized PEG quantifier")
        stack.extend(node.children)


def reject_left_recursion(grammar: Any) -> None:
    """Follow references reachable without consuming input, including nullable prefixes."""
    active: set[int] = set()
    nullable: dict[int, bool] = {}

    def visit(expr: Any) -> bool:
        key = id(expr)
        if key in active:
            raise ValueError("Left recursion")
        if key in nullable:
            return nullable[key]
        active.add(key)
        kind = type(expr).__name__
        if kind == "Sequence":
            empty = all(visit(member) for member in expr.members)
        elif kind == "OneOf":
            # Inspect all alternatives even when the first is nullable.
            alternatives = [visit(member) for member in expr.members]
            empty = any(alternatives)
        elif kind in {"Lookahead", "Quantifier"}:
            child_empty = visit(expr.members[0])
            empty = kind == "Lookahead" or expr.min == 0 or child_empty
        elif kind == "Regex":
            empty = expr.re.match("", timeout=0.05) is not None
        else:
            empty = not expr.literal
        active.remove(key)
        nullable[key] = empty
        return empty

    for expression in grammar.values():
        visit(expression)
