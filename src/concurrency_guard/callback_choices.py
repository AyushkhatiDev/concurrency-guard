"""Bounded callback alternatives for advisory diagnostics only."""
from __future__ import annotations

import ast

from concurrency_guard.async_scope import qualified


def imported(expr: ast.expr, bindings: dict[str, str], expected: str) -> bool:
    root = expr
    while isinstance(root, ast.Attribute):
        root = root.value
    return isinstance(root, ast.Name) and bool(bindings.get(root.id)) and qualified(expr, bindings) == expected


def dynamic_key(node: ast.expr) -> bool:
    return isinstance(node, (ast.Name, ast.Attribute)) or (
        isinstance(node, ast.Subscript) and isinstance(node.value, ast.Name)
        and isinstance(node.slice, ast.Constant)
    )


def candidates(value: ast.expr, bindings: dict[str, str] | None = None) -> list[ast.expr]:
    pending = [value]
    choices: list[ast.expr] = []
    remaining = 64
    while pending:
        if len(pending) > remaining:
            return []
        remaining -= 1
        item = pending.pop()
        if (isinstance(item, ast.Call) and bindings is not None
                and imported(item.func, bindings, "functools.partial") and item.args
                and not isinstance(item.args[0], ast.Starred)):
            pending.append(item.args[0])
        elif isinstance(item, ast.IfExp):
            if isinstance(item.test, ast.Constant):
                pending.append(item.body if item.test.value else item.orelse)
            else:
                pending.extend([item.orelse, item.body])
        elif (isinstance(item, ast.Call) and bindings is not None and imported(item.func, bindings, "random.choice")
              and len(item.args) == 1 and not item.keywords and isinstance(item.args[0], (ast.List, ast.Tuple))
              and len(item.args[0].elts) <= 32 and not any(isinstance(n, ast.Starred) for n in item.args[0].elts)):
            pending.extend(reversed(item.args[0].elts))
        elif (isinstance(item, ast.Subscript) and isinstance(item.value, (ast.List, ast.Tuple))
              and dynamic_key(item.slice) and len(item.value.elts) <= 32
              and not any(isinstance(v, ast.Starred) for v in item.value.elts)):
            pending.extend(reversed(item.value.elts))
        elif (isinstance(item, ast.Call) and isinstance(item.func, ast.Attribute)
              and item.func.attr == "get" and isinstance(item.func.value, ast.Dict)
              and len(item.args) in {1, 2} and dynamic_key(item.args[0])
              and not item.keywords and not any(isinstance(arg, ast.Starred) for arg in item.args)):
            pending.append(item.args[1] if len(item.args) == 2 else ast.Constant(value=None))
            pending.append(ast.Subscript(value=item.func.value, slice=item.args[0], ctx=ast.Load()))
        elif (isinstance(item, ast.Subscript) and isinstance(item.value, ast.IfExp)
              and dynamic_key(item.slice) and isinstance(item.value.body, (ast.Dict, ast.Tuple, ast.List))
              and isinstance(item.value.orelse, (ast.Dict, ast.Tuple, ast.List))):
            branch = item.value
            pending.append(ast.IfExp(test=branch.test,
                                     body=ast.Subscript(value=branch.body, slice=item.slice, ctx=ast.Load()),
                                     orelse=ast.Subscript(value=branch.orelse, slice=item.slice, ctx=ast.Load())))
        elif (isinstance(item, ast.Subscript) and isinstance(item.value, ast.BinOp)
              and isinstance(item.value.op, ast.BitOr) and dynamic_key(item.slice)):
            merged_keys: list[ast.expr | None] = []
            merged_values: list[ast.expr] = []
            parts: list[ast.expr] = [item.value]
            valid_merge = True
            while parts:
                cur_part = parts.pop()
                if isinstance(cur_part, ast.BinOp) and isinstance(cur_part.op, ast.BitOr):
                    parts.append(cur_part.right)
                    parts.append(cur_part.left)
                elif isinstance(cur_part, ast.Dict):
                    merged_keys.extend(cur_part.keys)
                    merged_values.extend(cur_part.values)
                else:
                    valid_merge = False
                    break
            if not valid_merge or len(merged_keys) > 32:
                return []
            merged = ast.Dict(keys=merged_keys, values=merged_values)
            pending.append(ast.Subscript(value=merged, slice=item.slice, ctx=ast.Load()))
        elif (isinstance(item, ast.Subscript) and isinstance(item.value, ast.Dict)
              and dynamic_key(item.slice) and len(item.value.keys) <= 32):
            entries: dict[tuple[type, object], ast.expr] = {}
            for key, callback in zip(item.value.keys, item.value.values):
                if (
                    not isinstance(key, ast.Constant)
                    or isinstance(key.value, bool)
                    or not isinstance(key.value, (str, int))
                ):
                    return []
                entries[(type(key.value), key.value)] = callback
            pending.extend(reversed(list(entries.values())))
        else:
            choices.append(item)
    return choices


def assignment(stmt: ast.stmt, name: str) -> ast.expr | None:
    if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
        target = stmt.targets[0]
        value: ast.expr | None = stmt.value
    elif isinstance(stmt, ast.AnnAssign):
        target = stmt.target
        value = stmt.value
    elif isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.NamedExpr):
        target = stmt.value.target
        value = stmt.value.value
    else:
        return None
    return value if isinstance(target, ast.Name) and target.id == name else None


def possible_handler(
    value: ast.expr, definitions: dict[ast.Name, ast.AsyncFunctionDef],
    prior: ast.stmt | None, current: ast.stmt, bindings: dict[str, str],
) -> ast.AsyncFunctionDef | None:
    if (isinstance(value, ast.Call) and isinstance(value.func, ast.Attribute) and value.func.attr == "get"
            and isinstance(value.func.value, ast.Name) and prior is not None
            and isinstance(current, ast.Expr) and isinstance(current.value, ast.Call)
            and current.value.args and current.value.args[0] is value
            and all(isinstance(arg, (ast.Name, ast.Constant)) for arg in value.args)):
        registry = assignment(prior, value.func.value.id)
        if isinstance(registry, ast.Dict):
            lookup = ast.Attribute(value=registry, attr="get", ctx=ast.Load())
            value = ast.Call(func=lookup, args=value.args, keywords=value.keywords)
    if (isinstance(value, ast.Subscript) and isinstance(value.value, ast.Name) and prior is not None
            and isinstance(current, ast.Expr) and isinstance(current.value, ast.Call)
            and current.value.args and current.value.args[0] is value and isinstance(value.slice, ast.Name)):
        saved = assignment(prior, value.value.id)
        if isinstance(saved, (ast.Dict, ast.Tuple, ast.List)):
            value = ast.Subscript(value=saved, slice=value.slice, ctx=ast.Load())
    if isinstance(value, ast.Name) and prior is not None:
        if any(isinstance(n, ast.NamedExpr) for n in ast.walk(current)):
            return None
        if isinstance(prior, ast.If) and len(prior.body) == len(prior.orelse) == 1:
            left = assignment(prior.body[0], value.id)
            right = assignment(prior.orelse[0], value.id)
            if left is None or right is None:
                return None
            value = ast.IfExp(test=prior.test, body=left, orelse=right)
        else:
            value = assignment(prior, value.id) or value
    options = candidates(value, bindings)
    if len(options) < 2:
        return None
    return next((definitions[n] for n in options if isinstance(n, ast.Name) and n in definitions), None)
