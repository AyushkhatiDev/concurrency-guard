"""Bounded string inference for dispatch keys. Never evaluate user code."""
from __future__ import annotations

import ast

MAX_KEY = 128
PREFIX = "literal:"


def _fold(node: ast.AST, names: dict[str, str], depth: int) -> str | None:
    if depth > 12:
        return None
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value if len(node.value) <= MAX_KEY else None
    if isinstance(node, ast.Name):
        key = names.get(node.id, "")
        if key.startswith(PREFIX):
            return key[len(PREFIX):]
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _fold(node.left, names, depth + 1)
        right = _fold(node.right, names, depth + 1)
        if left is not None and right is not None and len(left) + len(right) <= MAX_KEY:
            return left + right
    if isinstance(node, ast.JoinedStr) and len(node.values) <= 32:
        result = ""
        for component in node.values:
            if isinstance(component, ast.FormattedValue):
                if component.conversion not in {-1, 115} or component.format_spec is not None:
                    return None
                component = component.value
            part = _fold(component, names, depth + 1)
            if part is None or len(result) + len(part) > MAX_KEY:
                return None
            result += part
        return result
    if isinstance(node, ast.IfExp):
        if isinstance(node.test, ast.Constant):
            return _fold(node.body if node.test.value else node.orelse, names, depth + 1)
        left = _fold(node.body, names, depth + 1)
        if left is not None and left == _fold(node.orelse, names, depth + 1):
            return left
    return None


def literal_key(node: ast.AST, names: dict[str, str]) -> str | None:
    return _fold(node, names, 0)
