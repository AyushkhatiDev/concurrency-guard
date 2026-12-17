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
    return None


def literal_key(node: ast.AST, names: dict[str, str]) -> str | None:
    return _fold(node, names, 0)
