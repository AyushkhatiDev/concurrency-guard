"""Synchronous registration APIs recognized by import identity."""
from __future__ import annotations

import ast
from collections.abc import Iterator
from typing import Union

from concurrency_guard.async_scope import qualified
from concurrency_guard.callback_choices import possible_handler
from concurrency_guard.callbacks import OFFSETS
from concurrency_guard.discarded import reachable_statements, scoped_statements

Scope = Union[ast.Module, ast.FunctionDef, ast.AsyncFunctionDef]
Selector = Union[str, int]
REQUESTS = {f"requests.{prefix}{method}" for prefix in ("", "api.")
            for method in ("request", "get", "post", "put", "patch", "delete", "head", "options")}
CONTRACTS: dict[str, tuple[Selector, ...]] = {
    "signal.signal": (1, "handler"),
    "weakref.finalize": (1,),
    "threading.Timer": (1, "function"),
    "threading.Thread": (1, "target"),
    "atexit.register": (0,),
    "sqlalchemy.event.listen": (2, "fn"),
    "sqlalchemy.event.api.listen": (2, "fn"),
}


def argument(call: ast.Call, selector: Selector) -> ast.expr | None:
    if isinstance(selector, int):
        if len(call.args) <= selector or any(isinstance(a, ast.Starred) for a in call.args[:selector + 1]):
            return None
        return call.args[selector]
    return next((kw.value for kw in call.keywords if kw.arg == selector), None)


def sync_hooks(
    scope: Scope, names: dict[str, str], definitions: dict[ast.Name, ast.AsyncFunctionDef],
    custom: dict[str, Selector], review: bool = False,
) -> Iterator[tuple[ast.Call, ast.AsyncFunctionDef, bool]]:
    if not definitions:
        return
    statements = (((s, names) for s in reachable_statements(scope.body, names))
                  if isinstance(scope, ast.Module) else scoped_statements(scope, names))
    previous = {after: before for before, after in zip(scope.body, scope.body[1:])} if review else {}
    for stmt, bindings in statements:
        def choice(expr: ast.expr, prior: ast.stmt | None = previous.get(stmt), current: ast.stmt = stmt) -> ast.AsyncFunctionDef | None:
            if (isinstance(expr, ast.Name) and isinstance(prior, ast.Assign)
                    and len(prior.targets) == 1 and isinstance(prior.targets[0], ast.Name)
                    and prior.targets[0].id == expr.id
                    and not any(isinstance(n, ast.NamedExpr) for n in ast.walk(current))):
                expr = prior.value
            elif (isinstance(expr, ast.Name) and isinstance(prior, ast.AnnAssign)
                  and isinstance(prior.target, ast.Name) and prior.target.id == expr.id
                  and prior.value is not None and not any(isinstance(n, ast.NamedExpr) for n in ast.walk(current))):
                expr = prior.value
            elif (isinstance(expr, ast.Name) and isinstance(prior, ast.If)
                  and not isinstance(prior.test, ast.Constant)
                  and not any(isinstance(n, ast.NamedExpr) for n in ast.walk(current))):
                arms = []
                for block in (prior.body, prior.orelse):
                    if len(block) != 1 or not isinstance(block[0], ast.Assign):
                        return None
                    assign = block[0]
                    if (len(assign.targets) != 1 or not isinstance(assign.targets[0], ast.Name)
                            or assign.targets[0].id != expr.id):
                        return None
                    arms.append(assign.value)
                expr = ast.IfExp(test=prior.test, body=arms[0], orelse=arms[1])
            return possible_handler(expr, definitions)

        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        pending = list(ast.iter_child_nodes(stmt))
        while pending:
            node = pending.pop()
            if isinstance(node, (ast.stmt, ast.Lambda, ast.ListComp, ast.GeneratorExp, ast.SetComp, ast.DictComp)):
                continue
            if isinstance(node, ast.BoolOp):
                for operand in node.values:
                    pending.append(operand)
                    if isinstance(operand, ast.Constant) and bool(operand.value) == isinstance(node.op, ast.Or):
                        break
                continue
            if isinstance(node, ast.IfExp) and isinstance(node.test, ast.Constant):
                pending.append(node.body if node.test.value else node.orelse)
                continue
            pending.extend(ast.iter_child_nodes(node))
            if not isinstance(node, ast.Call):
                continue
            if review and (offset := OFFSETS.get(qualified(node.func, bindings))) is not None:
                callback = argument(node, offset)
                if callback is not None and (handler := choice(callback)):
                    yield node, handler, True
                continue
            root = node.func
            while isinstance(root, ast.Attribute):
                root = root.value
            if not isinstance(root, ast.Name) or not bindings.get(root.id):
                continue
            api = qualified(node.func, bindings)
            selectors = CONTRACTS.get(api, ())
            if api in custom:
                selectors = (*selectors, custom[api])
            if api in REQUESTS:
                hooks = argument(node, "hooks")
                if isinstance(hooks, ast.Dict):
                    for label, hook in reversed(list(zip(hooks.keys, hooks.values))):
                        if not isinstance(label, ast.Constant):
                            break
                        if label.value != "response":
                            continue
                        possible = None
                        for member in hook.elts if isinstance(hook, (ast.List, ast.Tuple)) else [hook]:
                            if isinstance(member, ast.Name) and member in definitions:
                                yield node, definitions[member], False
                                break
                            if review and possible is None:
                                possible = choice(member)
                        else:
                            if possible:
                                yield node, possible, True
                        break
            for selector in selectors:
                value = argument(node, selector)
                if (isinstance(value, ast.Call) and qualified(value.func, bindings) == "functools.partial"
                        and value.args):
                    value = value.args[0]
                if isinstance(value, ast.Name) and value in definitions:
                    yield node, definitions[value], False
                    break
                if review and value is not None and (handler := choice(value)):
                    yield node, handler, True
                    break
