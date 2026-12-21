"""Exact summaries for narrowly supported integer loops. Never execute user code."""
from __future__ import annotations

import ast
from math import comb

from concurrency_guard.iterations import integer
from concurrency_guard.loop_values import Bindings, number, scalar


def polynomial(expr: ast.expr, variables: set[str], depth: int = 0) -> int | None:
    """Bound the total polynomial degree before sampling any values."""
    if depth > 8:
        return None
    if integer(expr) is not None:
        return 0
    if isinstance(expr, ast.Name) and expr.id in variables:
        return 1
    if isinstance(expr, ast.UnaryOp) and isinstance(expr.op, (ast.USub, ast.UAdd)):
        return polynomial(expr.operand, variables, depth + 1)
    if not isinstance(expr, ast.BinOp):
        return None
    left = polynomial(expr.left, variables, depth + 1)
    right = polynomial(expr.right, variables, depth + 1)
    if isinstance(expr.op, ast.Pow) and left is not None:
        exponent = integer(expr.right)
        if exponent in {2, 3} and exponent is not None and left * exponent <= 3:
            return left * exponent
    if left is None or right is None:
        return None
    if isinstance(expr.op, (ast.Add, ast.Sub)):
        return max(left, right)
    if isinstance(expr.op, ast.Mult) and left + right <= 3:
        return left + right
    return None


def total(samples: list[int], count: int) -> int:
    """Sum a polynomial sequence from degree+1 samples using forward differences."""
    result = 0
    for order in range(1, len(samples) + 1):
        result += comb(count, order) * samples[0]
        samples = [b - a for a, b in zip(samples, samples[1:])]
    return result


def accumulate(stmt: ast.For, span: range, values: Bindings) -> dict[str, int] | None:
    if not span or not isinstance(stmt.target, ast.Name) or len(stmt.body) != 1:
        return None
    index = stmt.target.id
    update = stmt.body[0]
    if (not isinstance(update, ast.AugAssign) or not isinstance(update.target, ast.Name)
            or not isinstance(update.op, (ast.Add, ast.Sub)) or update.target.id == index):
        return None
    name = update.target.id
    start = scalar(values.get(name))
    degree = polynomial(update.value, {index})
    if start is None or degree is None:
        return None
    count = (span[-1] - span[0]) // span.step + 1
    samples = []
    for pos in range(min(count, degree + 1)):
        item = number(update.value, {index: frozenset({f"scalar:{span[pos]}"})})
        if item is None:
            return None
        samples.append(item)
    delta = total(samples, count)
    result = start + (delta if isinstance(update.op, ast.Add) else -delta)
    return {name: result, index: span[-1]} if result.bit_length() <= 512 else None
