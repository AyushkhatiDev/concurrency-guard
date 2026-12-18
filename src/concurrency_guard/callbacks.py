"""Validate synchronous event-loop callback registrations without invoking them."""
from __future__ import annotations

import ast
from collections.abc import Iterator
from typing import Union

from concurrency_guard.async_scope import qualified
from concurrency_guard.discarded import accepts_arguments, scoped_statements

OFFSETS = {"asyncio.loop.call_soon_threadsafe": 0, "asyncio.loop.call_at": 1, "asyncio.loop.call_later": 1, "asyncio.loop.call_soon": 0}


def invalid_callbacks(
    function: Union[ast.FunctionDef, ast.AsyncFunctionDef],
    names: dict[str, str],
    definitions: dict[ast.Name, ast.AsyncFunctionDef],
) -> Iterator[tuple[ast.Call, Union[ast.expr, ast.AsyncFunctionDef], str]]:
    # Avoid a second statement walk for functions without callback registrars.
    if (not any(value in OFFSETS for value in names.values())
            and not any(isinstance(n, ast.Attribute) and "asyncio.loop." + n.attr in OFFSETS
                        or isinstance(n, ast.Constant) and isinstance(n.value, str)
                        and "asyncio.loop." + n.value in OFFSETS for n in ast.walk(function))):
        return
    for stmt, scope in scoped_statements(function, names):
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        pending = list(ast.iter_child_nodes(stmt))
        while pending:
            expr = pending.pop()
            if isinstance(expr, (ast.stmt, ast.Lambda, ast.comprehension, ast.GeneratorExp,
                                 ast.ListComp, ast.DictComp, ast.SetComp)):
                continue
            if isinstance(expr, ast.BoolOp):
                for part in expr.values:
                    pending.append(part)
                    if isinstance(part, ast.Constant) and bool(part.value) == isinstance(expr.op, ast.Or):
                        break
                continue
            if isinstance(expr, ast.IfExp) and isinstance(expr.test, ast.Constant):
                pending.append(expr.body if expr.test.value else expr.orelse)
                continue
            pending.extend(ast.iter_child_nodes(expr))
            if not isinstance(expr, ast.Call):
                continue
            offset = OFFSETS.get(qualified(expr.func, scope))
            if offset == 0 and not expr.args and all(k.arg in {"callback", "context"} for k in expr.keywords):
                named = next((kw.value for kw in expr.keywords if kw.arg == "callback"), None)
                if named is not None and isinstance(named, ast.Name) and named in definitions:
                    definition = definitions[named]
                    if accepts_arguments(ast.Call(func=named, args=[], keywords=[]), definition):
                        yield expr, definition, "An async callback returns a coroutine that the event loop will not await."
                continue
            if offset is None or len(expr.args) <= offset or any(k.arg != "context" for k in expr.keywords):
                continue
            if any(isinstance(a, ast.Starred) for a in expr.args):
                continue
            callback = expr.args[offset]
            args = expr.args[offset + 1:]
            if (isinstance(callback, ast.Call) and qualified(callback.func, scope) == "functools.partial"
                    and callback.args and not callback.keywords):
                args = [*callback.args[1:], *args]
                callback = callback.args[0]
            if any(isinstance(arg, ast.Starred) for arg in args):
                continue
            runner = qualified(callback, scope)
            if ((runner in {"asyncio.run", "asyncio.Runner.instance.run", "asyncio.loop.run_until_complete"}
                 and len(args) == 1) or (runner == "asyncio.loop.run_forever" and not args)):
                yield expr, callback, "This callback attempts to enter another event loop on the active loop thread."
            if isinstance(callback, ast.Name) and callback in definitions:
                fn = definitions[callback]
                if accepts_arguments(ast.Call(func=callback, args=args, keywords=[]), fn):
                    yield expr, fn, "An async callback returns a coroutine that the event loop will not await."
