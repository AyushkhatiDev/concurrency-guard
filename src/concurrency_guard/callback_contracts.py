"""Synchronous registration APIs recognized by import identity."""
from __future__ import annotations

import ast
from collections.abc import Iterator
from typing import Union

from concurrency_guard.async_scope import qualified
from concurrency_guard.callback_choices import assignment, possible_handler
from concurrency_guard.callbacks import FUTURE_FACTORIES, OFFSETS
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
    "contextlib.ExitStack.callback": (1,),
    "contextlib.AsyncExitStack.callback": (1,),
    "sqlalchemy.event.listen": (2, "fn"),
    "sqlalchemy.event.api.listen": (2, "fn"),
}
def argument(call: ast.Call, selector: Selector) -> ast.expr | None:
    if isinstance(selector, int):
        if len(call.args) <= selector or any(isinstance(a, ast.Starred) for a in call.args[:selector + 1]):
            return None
        return call.args[selector]
    return next((kw.value for kw in call.keywords if kw.arg == selector), None)


def _sibling_predecessors(statements: list[ast.stmt]) -> dict[ast.stmt, ast.stmt]:
    """Map consecutive sibling statements across nested control-flow suites."""
    pairs: dict[ast.stmt, ast.stmt] = {}
    stack: list[list[ast.stmt]] = [statements]
    while stack:
        suite = stack.pop()
        for before, after in zip(suite, suite[1:]):
            pairs[after] = before
        for stmt in suite:
            if isinstance(stmt, (ast.If, ast.For, ast.AsyncFor, ast.While)):
                stack.extend((stmt.body, stmt.orelse))
            elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                stack.append(stmt.body)
            elif isinstance(stmt, ast.Try) or (hasattr(ast, "TryStar") and isinstance(stmt, ast.TryStar)):
                stack.extend((stmt.body, stmt.orelse, stmt.finalbody))
                for handler in stmt.handlers:
                    stack.append(handler.body)
            elif hasattr(ast, "Match") and isinstance(stmt, ast.Match):
                for case in stmt.cases:
                    stack.append(case.body)
    return pairs


def sync_hooks(
    scope: Scope, names: dict[str, str], definitions: dict[ast.Name, ast.AsyncFunctionDef],
    custom: dict[str, Selector], review: bool = False,
) -> Iterator[tuple[ast.Call, ast.AsyncFunctionDef, bool]]:
    if not definitions:
        return
    statements = (((s, names) for s in reachable_statements(scope.body, names))
                  if isinstance(scope, ast.Module) else scoped_statements(scope, names))
    previous = _sibling_predecessors(scope.body) if review else {}
    for stmt, bindings in statements:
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
            if (review and isinstance(node.func, ast.Attribute) and node.func.attr == "add_done_callback"
                    and len(node.args) == 1 and all(k.arg == "context" for k in node.keywords)):
                future = node.func.value
                before = previous.get(stmt)
                if isinstance(future, ast.Name) and before is not None:
                    future = assignment(before, future.id) or future
                if isinstance(future, ast.Call) and qualified(future.func, bindings) in FUTURE_FACTORIES:
                    choice = possible_handler(node.args[0], definitions, previous.get(stmt), stmt, bindings)
                    if choice:
                        yield node, choice, True
                continue
            if review and (offset := OFFSETS.get(qualified(node.func, bindings))) is not None:
                if any(k.arg not in {"context", "callback"} for k in node.keywords):
                    continue
                callback = argument(node, "callback" if not node.args and offset == 0 else offset)
                if callback is not None and (handler := possible_handler(callback, definitions, previous.get(stmt), stmt, bindings)):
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
                                possible = possible_handler(member, definitions, previous.get(stmt), stmt, bindings)
                        else:
                            if possible:
                                yield node, possible, True
                        break
            for selector in selectors:
                value = argument(node, selector)
                if (isinstance(value, ast.Call) and qualified(value.func, bindings) == "functools.partial"
                        and value.args and not isinstance(value.args[0], ast.Starred)):
                    value = value.args[0]
                if isinstance(value, ast.Name) and value in definitions:
                    yield node, definitions[value], False
                    break
                if review and value is not None and (handler := possible_handler(value, definitions, previous.get(stmt), stmt, bindings)):
                    yield node, handler, True
                    break
