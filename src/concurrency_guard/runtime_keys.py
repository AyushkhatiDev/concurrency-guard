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
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and not node.keywords:
        text = _fold(node.func.value, names, depth + 1)
        if text is None:
            return None
        if not node.args and node.func.attr == "lower":
            normalized = text.lower()
            return normalized if len(normalized) <= MAX_KEY else None
        if not node.args and node.func.attr == "strip":
            normalized = text.strip()
            return normalized if len(normalized) <= MAX_KEY else None
        if node.func.attr in {"removeprefix", "removesuffix"} and len(node.args) == 1:
            fragment = _fold(node.args[0], names, depth + 1)
            if fragment is not None:
                if node.func.attr == "removeprefix":
                    return text.removeprefix(fragment)
                return text.removesuffix(fragment)
        if node.func.attr == "join" and len(node.args) == 1 and isinstance(node.args[0], (ast.Tuple, ast.List)):
            if len(node.args[0].elts) > 32:
                return None
            parts = []
            for chunk in node.args[0].elts:
                piece = _fold(chunk, names, depth + 1)
                if piece is None:
                    return None
                parts.append(piece)
            joined = text.join(parts)
            return joined if len(joined) <= MAX_KEY else None
    if isinstance(node, ast.Subscript) and isinstance(node.value, (ast.Tuple, ast.List)):
        index = node.slice.value if isinstance(node.slice, ast.Constant) else None
        if (isinstance(node.slice, ast.UnaryOp) and isinstance(node.slice.op, ast.USub)
                and isinstance(node.slice.operand, ast.Constant) and type(node.slice.operand.value) is int):
            index = -node.slice.operand.value
        if (type(index) is int
                and -len(node.value.elts) <= index < len(node.value.elts)
                and not any(isinstance(part, ast.Starred) for part in node.value.elts)):
            return _fold(node.value.elts[index], names, depth + 1)
    if isinstance(node, ast.Subscript) and isinstance(node.value, ast.Dict) and len(node.value.keys) <= 32:
        lookup = _fold(node.slice, names, depth + 1)
        if lookup is not None:
            for label, entry in reversed(list(zip(node.value.keys, node.value.values))):
                if label is None:
                    return None
                name = _fold(label, names, depth + 1)
                if name is None:
                    return None
                if lookup == name:
                    return _fold(entry, names, depth + 1)
    if isinstance(node, ast.NamedExpr):
        return _fold(node.value, names, depth + 1)
    return None


def literal_key(node: ast.AST, names: dict[str, str]) -> str | None:
    return _fold(node, names, 0)
