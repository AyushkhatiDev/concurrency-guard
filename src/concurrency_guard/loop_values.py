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
    ast.BitOr: operator.or_,
    ast.BitXor: operator.xor,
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
    if isinstance(expr, ast.UnaryOp) and isinstance(expr.op, (ast.USub, ast.UAdd, ast.Invert)):
        operand = number(expr.operand, values, depth + 1)
        if operand is None:
            return None
        if isinstance(expr.op, ast.USub):
            return -operand
        if isinstance(expr.op, ast.Invert):
            return ~operand
        return operand
    if isinstance(expr, ast.BinOp):
        if isinstance(expr.op, ast.Pow):
            exponent = integer(expr.right)
            base = number(expr.left, values, depth + 1)
            if base is None or exponent is None or exponent not in {2, 3}:
                return None
            power: int = base ** exponent
            return power if power.bit_length() <= 512 else None
        if isinstance(expr.op, (ast.LShift, ast.RShift)):
            left = number(expr.left, values, depth + 1)
            right = number(expr.right, values, depth + 1)
            if left is None or right is None or not 0 <= right <= 512:
                return None
            shifted = left << right if isinstance(expr.op, ast.LShift) else left >> right
            return shifted if shifted.bit_length() <= 512 else None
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
    if len(test.ops) != len(test.comparators) or not test.ops:
        return None
    lhs = number(test.left, values)
    if lhs is None:
        return None
    overall = True
    for op_node, comp_expr in zip(test.ops, test.comparators):
        op = COMPARISONS.get(type(op_node))
        if op is None:
            return None
        rhs = number(comp_expr, values)
        if rhs is None:
            return None
        if not op(lhs, rhs):
            overall = False
        lhs = rhs
    return overall


def leading_control(stmt: ast.For) -> ast.If | None:
    """Find a deterministic exit guard after a simple assignment prefix."""
    if not isinstance(stmt.target, ast.Name):
        return None
    for position, candidate in enumerate(stmt.body):
        if isinstance(candidate, ast.If):
            break
        if not (isinstance(candidate, ast.Assign) and len(candidate.targets) == 1
                and isinstance(candidate.targets[0], ast.Name) and candidate.targets[0].id != stmt.target.id
                and isinstance(candidate.value, (ast.Name, ast.Constant, ast.BinOp))
                and not any(isinstance(n, (ast.Call, ast.NamedExpr, ast.Await)) for n in ast.walk(candidate.value))):
            return None
    else:
        return None
    guard = candidate
    test = guard.test
    if (guard.orelse or len(guard.body) != 1 or not isinstance(guard.body[0], (ast.Break, ast.Continue))
            or not isinstance(test, ast.Compare) or len(test.ops) != 1 or type(test.ops[0]) not in COMPARISONS):
        return None
    left, right = test.left, test.comparators[0]
    index: ast.expr = left
    if integer(left) is not None and not isinstance(right, ast.Constant):
        index, right = right, left
    elif integer(right) is None:
        return None
    if integer(right) is None:
        return None
    if isinstance(index, ast.BinOp) and isinstance(index.op, ast.Mod) and integer(index.right):
        index = index.left
    if not isinstance(index, ast.Name) or index.id != stmt.target.id:
        return None
    if any(isinstance(child, (ast.Break, ast.Continue)) for s in stmt.body[position + 1:] for child in ast.walk(s)):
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


def triangle(stmt: ast.For, span: range, names: dict[str, str]) -> tuple[str, int, ast.Assign | None] | None:
    """Summarize a constant write guarded by i+j == k for 0 <= j < i < n."""
    if (span.start != 0 or span.step != 1 or span.stop < 2 or not isinstance(stmt.target, ast.Name)
            or len(stmt.body) != 1 or not isinstance(stmt.body[0], ast.For)):
        return None
    child = stmt.body[0]
    if (child.orelse or not isinstance(child.target, ast.Name) or len(child.body) != 1
            or not isinstance(child.body[0], ast.If) or not isinstance(child.iter, ast.Call)):
        return None
    outer, inner = stmt.target.id, child.target.id
    call = child.iter
    if (outer == inner or not isinstance(call.func, ast.Name)
            or names.get(call.func.id, call.func.id) not in {"range", "builtins.range"}
            or call.func.id in {outer, inner} or call.keywords or len(call.args) != 1):
        return None
    stop = call.args[0]
    inclusive = (isinstance(stop, ast.BinOp) and isinstance(stop.op, ast.Add)
                 and isinstance(stop.left, ast.Name) and stop.left.id == outer and integer(stop.right) == 1)
    if not inclusive and (not isinstance(stop, ast.Name) or stop.id != outer):
        return None
    guard = child.body[0]
    test = guard.test
    if (guard.orelse or len(guard.body) != 1 or not isinstance(guard.body[0], ast.Assign)
            or not isinstance(test, ast.Compare) or len(test.ops) != 1 or type(test.ops[0]) not in COMPARISONS):
        return None
    write = guard.body[0]
    if (len(write.targets) != 1 or not isinstance(write.targets[0], ast.Name)
            or write.targets[0].id in {outer, inner, call.func.id}
            or not (isinstance(write.value, ast.Constant) or integer(write.value) is not None)):
        return None
    pair, bound = test.left, test.comparators[0]
    reversed_test = isinstance(bound, ast.BinOp)
    if reversed_test:
        pair, bound = bound, pair
    target = integer(bound)
    if (target is None or not isinstance(pair, ast.BinOp) or not isinstance(pair.op, (ast.Add, ast.Sub))
            or not isinstance(pair.left, ast.Name) or not isinstance(pair.right, ast.Name)
            or {pair.left.id, pair.right.id} != {outer, inner}):
        return None
    # Each row i contributes the interval [i, 2*i-1]. Their union is contiguous.
    last = span[-1] if inclusive else span[-1] - 1
    low, high = (0 if inclusive else 1), span[-1] + last
    if isinstance(pair.op, ast.Sub):
        high = span[-1]
        if pair.left.id == inner:
            low, high = -high, -low
    op = COMPARISONS[type(test.ops[0])]
    if isinstance(test.ops[0], ast.Eq):
        hit = low <= target <= high
    else:
        hit = any(op(target, endpoint) if reversed_test else op(endpoint, target) for endpoint in (low, high))
    return inner, last, write if hit else None
