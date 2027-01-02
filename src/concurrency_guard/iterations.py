"""Small deterministic iterable adapters. No user code is evaluated."""
from __future__ import annotations

import ast
import sys


def integer(node: ast.expr) -> int | None:
    # Very large hexadecimal literals can exceed Python's decimal conversion limit.
    literal = node.operand if isinstance(node, ast.UnaryOp) else node
    if isinstance(literal, ast.Constant) and isinstance(literal.value, int) and literal.value.bit_length() > 512:
        return None
    if (isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.UAdd)
            and isinstance(node.operand, ast.Constant) and type(node.operand.value) is int):
        return int(node.operand.value)
    if isinstance(node, ast.Constant) and type(node.value) is int:
        return int(node.value)
    if (isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub)
            and isinstance(node.operand, ast.Constant) and type(node.operand.value) is int):
        return -int(node.operand.value)
    return None


def literal_slice(node: ast.Slice) -> slice | None:
    limits = (node.lower, node.upper, node.step)
    if any(n is not None and integer(n) is None for n in limits):
        return None
    bounds = slice(*(integer(n) if n is not None else None for n in limits))
    return bounds if bounds.step != 0 else None


def static_range(expr: ast.expr, names: dict[str, str]) -> range | None:
    if isinstance(expr, ast.Subscript) and isinstance(expr.slice, ast.Slice) and isinstance(expr.value, ast.Call):
        base = static_range(expr.value, names)
        bounds = literal_slice(expr.slice)
        return base[bounds] if base is not None and bounds is not None else None
    if (not isinstance(expr, ast.Call) or not isinstance(expr.func, ast.Name)
            or names.get(expr.func.id, expr.func.id) not in {"range", "builtins.range"}
            or expr.keywords or not 1 <= len(expr.args) <= 3):
        return None
    args = [integer(a) for a in expr.args]
    if any(a is None for a in args) or len(args) == 3 and args[2] == 0:
        return None
    return range(*(a for a in args if a is not None))


def iterator_name(call: ast.Call, names: dict[str, str]) -> str:
    """Require a real import binding, including from-import aliases."""
    fn = call.func
    if isinstance(fn, ast.Name):
        return names.get(fn.id, "")
    if isinstance(fn, ast.Attribute) and fn.attr == "from_iterable":
        owner = fn.value
        if (isinstance(owner, ast.Name) and names.get(owner.id) == "itertools.chain"
                or isinstance(owner, ast.Attribute) and owner.attr == "chain"
                and isinstance(owner.value, ast.Name) and names.get(owner.value.id) == "itertools"):
            return "itertools.chain.from_iterable"
    if isinstance(fn, ast.Attribute) and isinstance(fn.value, ast.Name) and names.get(fn.value.id) == "itertools":
        return "itertools." + fn.attr
    return ""


def cardinality(expr: ast.expr, names: dict[str, str], depth: int = 0) -> int | None:
    if depth > 8:
        return None
    if isinstance(expr, ast.Subscript) and isinstance(expr.slice, ast.Slice):
        size = cardinality(expr.value, names, depth + 1)
        bounds = literal_slice(expr.slice)
        if size is None or bounds is None:
            return None
        selected = range(size)[bounds]
        return (selected[-1] - selected[0]) // selected.step + 1 if selected else 0
    if isinstance(expr, ast.Constant) and isinstance(expr.value, (str, bytes)):
        return len(expr.value)
    if isinstance(expr, (ast.Tuple, ast.List)) and not any(isinstance(v, ast.Starred) for v in expr.elts):
        return len(expr.elts)
    span = static_range(expr, names)
    if span is not None:
        return 0 if span == range(0) else (span[-1] - span[0]) // span.step + 1
    if (isinstance(expr, ast.Call) and isinstance(expr.func, ast.Name)
            and names.get(expr.func.id, expr.func.id).removeprefix("builtins.") in {"reversed", "iter"}
            and len(expr.args) == 1 and not expr.keywords):
        return cardinality(expr.args[0], names, depth + 1)
    if isinstance(expr, ast.Call) and empty_adapter(expr, names):
        return 0
    return None


def islice_bounds(args: list[ast.expr]) -> slice | None:
    if not 2 <= len(args) <= 4:
        return None
    bounds: list[int | None] = []
    for arg in args[1:]:
        if isinstance(arg, ast.Constant) and arg.value is None:
            bounds.append(None)
        else:
            value = integer(arg)
            if value is None or not 0 <= value <= sys.maxsize:
                return None
            bounds.append(value)
    if len(bounds) == 3 and bounds[-1] == 0:
        return None
    return slice(*bounds)


def empty_adapter(call: ast.Call, names: dict[str, str]) -> bool:
    name = iterator_name(call, names)
    if name == "itertools.cycle" and len(call.args) == 1 and not call.keywords:
        return cardinality(call.args[0], names) == 0
    if name == "itertools.accumulate" and len(call.args) in {1, 2} and not call.keywords:
        return cardinality(call.args[0], names) == 0
    if name == "itertools.zip_longest" and (not call.keywords or (
        len(call.keywords) == 1 and call.keywords[0].arg == "fillvalue"
    )):
        return all(cardinality(arg, names) == 0 for arg in call.args)
    if name == "itertools.compress" and len(call.args) == 2 and not call.keywords:
        mask = call.args[1]
        if isinstance(mask, (ast.Tuple, ast.List)) and all(
            isinstance(bit, ast.Constant) and not bit.value for bit in mask.elts
        ):
            return True
        return any(cardinality(arg, names) == 0 for arg in call.args)
    if name in {"itertools.permutations", "itertools.combinations"} and len(call.args) == 2 and not call.keywords:
        size, width = cardinality(call.args[0], names), integer(call.args[1])
        return size is not None and width is not None and size < width <= sys.maxsize
    if name == "itertools.combinations_with_replacement" and len(call.args) == 2 and not call.keywords:
        width = integer(call.args[1])
        return cardinality(call.args[0], names) == 0 and width is not None and 0 < width <= sys.maxsize
    if name == "itertools.groupby" and len(call.args) == 1 and not call.keywords:
        return cardinality(call.args[0], names) == 0
    if name in {"itertools.dropwhile", "itertools.takewhile", "itertools.filterfalse"} and (
        len(call.args) == 2 and not call.keywords
    ):
        return cardinality(call.args[1], names) == 0
    if (name == "itertools.chain.from_iterable" and len(call.args) == 1 and not call.keywords
            and isinstance(call.args[0], (ast.List, ast.Tuple))):
        return all(cardinality(v, names) == 0 for v in call.args[0].elts)
    if name == "itertools.islice" and not call.keywords:
        bounds = islice_bounds(call.args)
        if bounds is not None:
            start = bounds.start or 0
            size = cardinality(call.args[0], names)
            return (bounds.stop is not None and start >= bounds.stop) or (size is not None and start >= size)
    if name == "itertools.chain" and not call.keywords:
        return all(cardinality(v, names) == 0 for v in call.args)
    if name == "itertools.repeat" and len(call.args) == 2 and not call.keywords:
        times = integer(call.args[1])
        return times is not None and times <= 0
    if name == "itertools.pairwise" and len(call.args) == 1 and not call.keywords:
        return cardinality(call.args[0], names) in {0, 1}
    if name == "itertools.product" and (not call.keywords or (
        len(call.keywords) == 1 and call.keywords[0].arg == "repeat" and (integer(call.keywords[0].value) or 0) > 0
    )):
        return any(cardinality(a, names) == 0 for a in call.args)
    return False


def empty_builtin(expr: ast.expr, names: dict[str, str]) -> bool:
    """Only use definite zero-trip builtins with no dynamic arguments."""
    if isinstance(expr, ast.Call) and empty_adapter(expr, names):
        return True
    if isinstance(expr, ast.Subscript):
        return cardinality(expr, names) == 0
    if not isinstance(expr, ast.Call) or not isinstance(expr.func, ast.Name):
        return False
    name = names.get(expr.func.id, expr.func.id).removeprefix("builtins.")
    if (name == "zip" and len(expr.keywords) == 1 and expr.keywords[0].arg == "strict"
            and isinstance(expr.keywords[0].value, ast.Constant) and type(expr.keywords[0].value.value) is bool):
        return not expr.args or any(cardinality(a, names) == 0 for a in expr.args)
    if (name == "sorted" and len(expr.args) == 1 and len(expr.keywords) == 1
            and expr.keywords[0].arg == "reverse" and isinstance(expr.keywords[0].value, ast.Constant)
            and type(expr.keywords[0].value.value) is bool):
        return cardinality(expr.args[0], names) == 0
    if expr.keywords and not (
        name == "enumerate" and len(expr.args) == len(expr.keywords) == 1
        and expr.keywords[0].arg == "start" and integer(expr.keywords[0].value) is not None
    ):
        return False
    if name in {"list", "tuple", "set", "frozenset", "dict"} and not expr.args:
        return True
    if name in {"list", "tuple", "set", "frozenset", "dict", "iter", "sorted"} and len(expr.args) == 1:
        return cardinality(expr.args[0], names) == 0
    if name == "filter" and len(expr.args) == 2:
        return cardinality(expr.args[1], names) == 0
    if name == "map" and len(expr.args) >= 2:
        return any(cardinality(arg, names) == 0 for arg in expr.args[1:])
    if name == "range":
        return static_range(expr, names) == range(0)
    if (name in {"enumerate", "reversed"} and len(expr.args) == 1
            or name == "enumerate" and len(expr.args) == 2 and integer(expr.args[1]) is not None):
        arg = expr.args[0]
        return cardinality(arg, names) == 0
    if name == "zip":
        return not expr.args or any(cardinality(arg, names) == 0 for arg in expr.args)
    return False


def repeats_fixed_writes(body: list[ast.stmt], names: dict[str, str], depth: int = 0) -> bool:
    """One pass suffices when every write is independent of earlier iterations."""
    if depth > 12:
        return False
    for stmt in body:
        if isinstance(stmt, ast.Pass):
            continue
        if (isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name)
                and (isinstance(stmt.value, ast.Constant) or integer(stmt.value) is not None)):
            continue
        if (isinstance(stmt, ast.For) and isinstance(stmt.target, ast.Name) and not stmt.orelse
                and static_range(stmt.iter, names) is not None and (
                    repeats_fixed_writes(stmt.body, names, depth + 1)
                    or guard_indices(stmt, range(1), names, depth + 1) is not None
                )):
            continue
        return False
    return True


def guard_indices(stmt: ast.For, span: range, names: dict[str, str], depth: int = 0) -> list[int] | None:
    """Represent all reachable arms of one index test in final-write order."""
    if not isinstance(stmt.target, ast.Name) or len(stmt.body) != 1 or not isinstance(stmt.body[0], ast.If):
        return None
    branch = stmt.body[0]
    test = branch.test
    if (not isinstance(test, ast.Compare) or len(test.ops) != 1
            or not isinstance(test.ops[0], (ast.Eq, ast.NotEq, ast.Lt, ast.LtE, ast.Gt, ast.GtE))
            or not repeats_fixed_writes(branch.body + branch.orelse, names, depth + 1)):
        return None
    index, limit = test.left, test.comparators[0]
    if isinstance(limit, ast.Name):
        index, limit = limit, index
    if not isinstance(index, ast.Name) or index.id != stmt.target.id:
        return None
    bound = integer(limit)
    if bound is None:
        return None
    if span == range(0):
        return []
    indices = [span[0]]
    if bound in span and bound not in {span[0], span[-1]}:
        indices.append(bound)
    if span[0] != span[-1]:
        indices.append(span[-1])
    return indices


def empty_named_range(expr: ast.expr, names: dict[str, str], prior: ast.stmt | None) -> bool:
    """Prove empty ranges from an immediately preceding literal bound."""
    if isinstance(prior, ast.AnnAssign) and prior.value is not None:
        prior = ast.Assign(targets=[prior.target], value=prior.value)
    if not (isinstance(prior, ast.Assign) and len(prior.targets) == 1 and isinstance(prior.targets[0], ast.Name)
            and isinstance(expr, ast.Call) and isinstance(expr.func, ast.Name) and not expr.keywords
            and names.get(expr.func.id, expr.func.id) in {"range", "builtins.range"}):
        return False
    variable = prior.targets[0].id
    if variable == expr.func.id or integer(prior.value) is None:
        return False
    args = [prior.value if isinstance(a, ast.Name) and a.id == variable else a for a in expr.args]
    return static_range(ast.Call(func=expr.func, args=args, keywords=[]), names) == range(0)


def invalid_range(stmt: ast.For, names: dict[str, str]) -> bool:
    call = stmt.iter
    return (isinstance(call, ast.Call) and isinstance(call.func, ast.Name)
            and names.get(call.func.id, call.func.id) in {"range", "builtins.range"}
            and not call.keywords and len(call.args) == 3 and integer(call.args[2]) == 0
            and all(integer(arg) is not None for arg in call.args))


def strict_mismatch(stmt: ast.For, names: dict[str, str]) -> bool:
    """Only exhaustion raises for unequal strict inputs. A break can exit first."""
    call = stmt.iter
    if (not isinstance(call, ast.Call) or not isinstance(call.func, ast.Name)
            or names.get(call.func.id, call.func.id) not in {"zip", "builtins.zip"}
            or len(call.keywords) != 1 or call.keywords[0].arg != "strict"
            or not isinstance(call.keywords[0].value, ast.Constant) or call.keywords[0].value.value is not True
            or any(isinstance(n, ast.Break) for n in ast.walk(stmt))):
        return False
    sizes = set()
    for arg in call.args:
        size = cardinality(arg, names)
        if size is None:
            return False
        sizes.add(size)
    return len(sizes) > 1
