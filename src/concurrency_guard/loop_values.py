"""Small integer expressions over known loop values, never application objects."""
from __future__ import annotations

import ast
import operator
from collections.abc import Callable

from concurrency_guard.iterations import integer

Bindings = dict[str, frozenset[str]]
OPS: dict[type[ast.operator], Callable[[int, int], int]] = {
    ast.FloorDiv: operator.floordiv,
    ast.BitAnd: operator.and_,
    ast.Mod: operator.mod,
    ast.Mult: operator.mul,
    ast.Add: operator.add,
    ast.Sub: operator.sub,
}


def scalar(choices: frozenset[str] | None) -> int | None:
    if not choices or len(choices) != 1:
        return None
    value = next(iter(choices))
    if value.startswith("scalar:") and len(value) <= 164 and value[7:].removeprefix("-").isdigit():
        return int(value[7:])
    return None


def number(expr: ast.expr, values: Bindings, depth: int = 0) -> int | None:
    if depth > 8:
        return None
    if isinstance(expr, ast.Name):
        return scalar(values.get(expr.id))
    if isinstance(expr, ast.UnaryOp) and isinstance(expr.op, (ast.USub, ast.UAdd)):
        operand = number(expr.operand, values, depth + 1)
        if operand is None:
            return None
        return -operand if isinstance(expr.op, ast.USub) else operand
    if isinstance(expr, ast.BinOp):
        op = OPS.get(type(expr.op))
        if op is None:
            return None
        left = number(expr.left, values, depth + 1)
        right = number(expr.right, values, depth + 1)
        if left is None or right is None or (isinstance(expr.op, (ast.Mod, ast.FloorDiv)) and not right):
            return None
        result = op(left, right)
        return result if result.bit_length() <= 512 else None
    return integer(expr)


COMPARISONS: dict[type[ast.cmpop], Callable[[int, int], bool]] = {
    ast.Eq: operator.eq, ast.NotEq: operator.ne,
    ast.Lt: operator.lt, ast.LtE: operator.le, ast.Gt: operator.gt, ast.GtE: operator.ge,
}


def compare(test: ast.Compare, values: Bindings) -> bool | None:
    op = COMPARISONS.get(type(test.ops[0]))
    if op is None:
        return None
    left = number(test.left, values)
    right = number(test.comparators[0], values)
    return None if left is None or right is None else op(left, right)


def leading_control(stmt: ast.For) -> ast.If | None:
    """Accept only a single leading index guard with a known comparison."""
    if not isinstance(stmt.target, ast.Name) or not stmt.body or not isinstance(stmt.body[0], ast.If):
        return None
    guard = stmt.body[0]
    test = guard.test
    if (guard.orelse or len(guard.body) != 1 or not isinstance(guard.body[0], (ast.Break, ast.Continue))
            or not isinstance(test, ast.Compare) or len(test.ops) != 1 or type(test.ops[0]) not in COMPARISONS
            or integer(test.comparators[0]) is None):
        return None
    index = test.left
    if isinstance(index, ast.BinOp) and isinstance(index.op, ast.Mod) and integer(index.right):
        index = index.left
    if not isinstance(index, ast.Name) or index.id != stmt.target.id:
        return None
    if any(isinstance(child, (ast.Break, ast.Continue)) for s in stmt.body[1:] for child in ast.walk(s)):
        return None
    return guard


def affine(expr: ast.expr, index: str, depth: int = 0) -> tuple[int, int] | None:
    """Return coefficients a, b of a*i+b for side-effect-free integer expressions."""
    if depth > 8:
        return None
    literal = integer(expr)
    if literal is not None:
        return 0, literal
    if isinstance(expr, ast.Name) and expr.id == index:
        return 1, 0
    if isinstance(expr, ast.UnaryOp) and isinstance(expr.op, (ast.USub, ast.UAdd)):
        inner = affine(expr.operand, index, depth + 1)
        if inner and isinstance(expr.op, ast.USub):
            return -inner[0], -inner[1]
        return inner
    if not isinstance(expr, ast.BinOp):
        return None
    left = affine(expr.left, index, depth + 1)
    right = affine(expr.right, index, depth + 1)
    if left is None or right is None:
        return None
    a, b = left
    c, d = right
    if isinstance(expr.op, ast.Mult) and not (a and c):
        slope, offset = a * d + b * c, b * d
        if max(slope.bit_length(), offset.bit_length()) <= 512:
            return slope, offset
        return None
    if isinstance(expr.op, ast.Add):
        return a + c, b + d
    if isinstance(expr.op, ast.Sub):
        return a - c, b - d
    return None


def counter_update(stmt: ast.For, span: range, values: Bindings) -> tuple[str, int] | None:
    """Summarize a single additive recurrence over exact built-in integers."""
    if not isinstance(stmt.target, ast.Name) or len(stmt.body) != 1 or span == range(0):
        return None
    update = stmt.body[0]
    if (not isinstance(update, ast.AugAssign) or not isinstance(update.target, ast.Name)
            or not isinstance(update.op, (ast.Add, ast.Sub)) or update.target.id == stmt.target.id):
        return None
    start = scalar(values.get(update.target.id))
    coefficients = affine(update.value, stmt.target.id)
    if start is None or coefficients is None:
        return None
    count = (span[-1] - span[0]) // span.step + 1
    slope, offset = coefficients
    change = slope * ((span[0] + span[-1]) * count // 2) + offset * count
    result = start + (change if isinstance(update.op, ast.Add) else -change)
    return (update.target.id, result) if result.bit_length() <= 512 else None
