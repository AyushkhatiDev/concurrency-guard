"""Small integer expressions over known loop values, never application objects."""
from __future__ import annotations

import ast
import operator
from collections.abc import Callable

from concurrency_guard.iterations import integer

Bindings = dict[str, frozenset[str]]
OPS: dict[type[ast.operator], Callable[[int, int], int]] = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
}


def number(expr: ast.expr, values: Bindings, depth: int = 0) -> int | None:
    if depth > 8:
        return None
    if isinstance(expr, ast.Name):
        choices = values.get(expr.id)
        if not choices or len(choices) != 1:
            return None
        value = next(iter(choices))
        if value.startswith("scalar:") and len(value) <= 164 and value[7:].removeprefix("-").isdigit():
            return int(value[7:])
        return None
    if isinstance(expr, ast.BinOp):
        op = OPS.get(type(expr.op))
        if op is None:
            return None
        left = number(expr.left, values, depth + 1)
        right = number(expr.right, values, depth + 1)
        if left is None or right is None:
            return None
        result = op(left, right)
        return result if result.bit_length() <= 512 else None
    return integer(expr)
