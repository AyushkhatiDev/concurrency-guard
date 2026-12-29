"""Exact summaries for narrowly supported integer loops. Never execute user code."""
from __future__ import annotations

import ast
from math import comb

from concurrency_guard.iterations import integer, static_range
from concurrency_guard.loop_values import Bindings, affine, number, scalar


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


def coupled(stmt: ast.For, span: range, values: Bindings) -> dict[str, int] | None:
    """Compute a prefix sum of the first counter after each update."""
    if not span or not isinstance(stmt.target, ast.Name) or len(stmt.body) != 2:
        return None
    first, second = stmt.body
    if (not isinstance(first, ast.AugAssign) or not isinstance(second, ast.AugAssign)
            or not isinstance(first.target, ast.Name) or not isinstance(second.target, ast.Name)
            or not isinstance(first.op, (ast.Add, ast.Sub)) or not isinstance(second.op, (ast.Add, ast.Sub))
            or not isinstance(second.value, ast.Name) or second.value.id != first.target.id):
        return None
    index, x, y = stmt.target.id, first.target.id, second.target.id
    if len({index, x, y}) != 3:
        return None
    a, b = scalar(values.get(x)), scalar(values.get(y))
    degree = polynomial(first.value, {index})
    if a is None or b is None or degree is None:
        return None
    count = (span[-1] - span[0]) // span.step + 1
    changes = []
    for pos in range(min(degree+2, count)):
        step = number(first.value, {index: frozenset({f"scalar:{span[pos]}"})})
        if step is None:
            return None
        changes.append(step if isinstance(first.op, ast.Add) else -step)
    final = a + total(changes, count)
    weighted = a*count + total([(count-i)*d for i, d in enumerate(changes)], count)
    result = b + (weighted if isinstance(second.op, ast.Add) else -weighted)
    if max(final.bit_length(), result.bit_length()) > 512:
        return None
    return {x: final, y: result, index: span[-1]}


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


def nested(stmt: ast.For, span: range, values: Bindings, names: dict[str, str]) -> dict[str, int] | None:
    """Sum a polynomial across static rows or nonnegative triangular row lengths."""
    if (not span or not isinstance(stmt.target, ast.Name) or len(stmt.body) != 1
            or not isinstance(stmt.body[0], ast.For)):
        return None
    row = stmt.body[0]
    if (row.orelse or not isinstance(row.target, ast.Name) or not isinstance(row.iter, ast.Call)
            or len(row.body) != 1 or not isinstance(row.body[0], ast.AugAssign)):
        return None
    call, update = row.iter, row.body[0]
    if (not isinstance(call.func, ast.Name) or names.get(call.func.id, call.func.id) not in {"range", "builtins.range"}
            or call.keywords or not isinstance(update.target, ast.Name)
            or not isinstance(update.op, (ast.Add, ast.Sub))):
        return None
    i, j, target = stmt.target.id, row.target.id, update.target.id
    if len({i, j, target, call.func.id}) != 4:
        return None
    initial = scalar(values.get(target))
    degree = polynomial(update.value, {i, j})
    if initial is None or degree is None:
        return None
    fixed = static_range(call, names)
    slope, offset = 0, 0
    if fixed is None:
        bound_expr = (
            call.args[0]
            if len(call.args) == 1
            else call.args[1]
            if len(call.args) == 2 and integer(call.args[0]) == 0
            else None
        )
        terms = affine(bound_expr, i) if bound_expr is not None else None
        if terms is None:
            return None
        slope, offset = terms
        if slope*span[0] + offset < 0 or slope*span[-1] + offset <= 0:
            return None
    elif not fixed:
        return {i: span[-1]}
    count = (span[-1]-span[0]) // span.step + 1
    sums = []
    for pos in range(min(count, degree+2)):
        outer = span[pos]
        inner = fixed if fixed is not None else range(slope*outer + offset)
        length = (inner[-1]-inner[0]) // inner.step + 1 if inner else 0
        samples = []
        for k in range(min(length, degree+1)):
            point = {i: frozenset({f"scalar:{outer}"}), j: frozenset({f"scalar:{inner[k]}"})}
            value = number(update.value, point)
            if value is None:
                return None
            samples.append(value)
        sums.append(total(samples, length))
    delta = total(sums, count)
    result = initial + (delta if isinstance(update.op, ast.Add) else -delta)
    if result.bit_length() > 512:
        return None
    return {i: span[-1], j: fixed[-1] if fixed is not None else slope*span[-1]+offset-1, target: result}
