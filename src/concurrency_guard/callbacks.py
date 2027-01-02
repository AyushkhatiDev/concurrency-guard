"""Validate synchronous event-loop callback registrations without invoking them."""
from __future__ import annotations

import ast
from collections.abc import Iterator
from typing import Union

from concurrency_guard.async_scope import qualified, scope_nodes
from concurrency_guard.discarded import accepts_arguments, scoped_statements

FUTURE_FACTORIES = {"asyncio.ensure_future", "asyncio.create_task", "asyncio.loop.create_task", "asyncio.Future", "asyncio.loop.create_future"}
OFFSETS = {"asyncio.loop.call_soon_threadsafe": 0, "asyncio.loop.call_at": 1, "asyncio.loop.call_later": 1, "asyncio.loop.call_soon": 0}


def invalid_callbacks(
    function: Union[ast.FunctionDef, ast.AsyncFunctionDef],
    names: dict[str, str],
    definitions: dict[ast.Name, ast.AsyncFunctionDef],
) -> Iterator[tuple[ast.Call, Union[ast.expr, ast.AsyncFunctionDef], str]]:
    future_names: dict[str, int] = {}
    has_completion = any(isinstance(n, ast.Attribute) and n.attr == "add_done_callback" for n in scope_nodes(function))
    if has_completion:
        nodes = list(scope_nodes(function))
        for stmt in function.body:
            if (isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name)
                    and isinstance(stmt.value, ast.Call) and qualified(stmt.value.func, names) in FUTURE_FACTORIES):
                var = stmt.targets[0].id
                if sum(isinstance(n, ast.Name) and n.id == var and isinstance(n.ctx, (ast.Store, ast.Del))
                       for n in nodes) == 1:
                    future_names[var] = stmt.end_lineno or stmt.lineno
    # Avoid a second statement walk for functions without callback registrars.
    if (not has_completion and not any(value in OFFSETS for value in names.values())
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
            if (isinstance(expr.func, ast.Attribute) and expr.func.attr == "add_done_callback"
                    and ((isinstance(expr.func.value, ast.Name) and expr.func.value.id in future_names
                          and expr.lineno > future_names[expr.func.value.id])
                         or (isinstance(expr.func.value, ast.Call)
                             and qualified(expr.func.value.func, scope) in FUTURE_FACTORIES))
                    and len(expr.args) == 1 and isinstance(expr.args[0], ast.Name)
                    and all(kw.arg == "context" for kw in expr.keywords)):
                handler = definitions.get(expr.args[0])
                if handler and accepts_arguments(ast.Call(func=expr.args[0], args=[expr.func.value], keywords=[]), handler):
                    yield expr, handler, "A completion callback returns a coroutine that the event loop will not await."
                continue
            offset = OFFSETS.get(qualified(expr.func, scope))
            if offset == 0 and not expr.args and all(k.arg in {"callback", "context"} for k in expr.keywords):
                named = next((kw.value for kw in expr.keywords if kw.arg == "callback"), None)
                if named is not None:
                    named_args: list[ast.expr] = []
                    named_kws: list[ast.keyword] = []
                    is_partial = False
                    if (isinstance(named, ast.Call) and qualified(named.func, scope) == "functools.partial"
                            and named.args and not isinstance(named.args[0], ast.Starred)
                            and not any(isinstance(a, ast.Starred) for a in named.args[1:])
                            and all(k.arg is not None for k in named.keywords)):
                        is_partial = True
                        named_args = list(named.args[1:])
                        named_kws = list(named.keywords)
                        named = named.args[0]
                    runner = qualified(named, scope)
                    if (
                        (not is_partial and runner in {
                            "asyncio.run", "asyncio.Runner.instance.run",
                            "asyncio.loop.run_until_complete", "asyncio.loop.run_forever",
                        })
                        or (
                            is_partial and (
                                (runner in {"asyncio.run", "asyncio.Runner.instance.run", "asyncio.loop.run_until_complete"}
                                 and len(named_args) == 1 and not named_kws)
                                or (runner == "asyncio.loop.run_forever" and not named_args and not named_kws)
                            )
                        )
                    ):
                        yield expr, named, "This callback attempts to enter another event loop on the active loop thread."
                    elif isinstance(named, ast.Name) and named in definitions:
                        definition = definitions[named]
                        if accepts_arguments(ast.Call(func=named, args=named_args, keywords=named_kws), definition):
                            yield expr, definition, "An async callback returns a coroutine that the event loop will not await."
                continue
            if offset is None or len(expr.args) <= offset or any(k.arg != "context" for k in expr.keywords):
                continue
            if any(isinstance(a, ast.Starred) for a in expr.args):
                continue
            callback = expr.args[offset]
            args = expr.args[offset + 1:]
            partial_kws: list[ast.keyword] = []
            if (isinstance(callback, ast.Call) and qualified(callback.func, scope) == "functools.partial"
                    and callback.args and not isinstance(callback.args[0], ast.Starred)
                    and not any(isinstance(a, ast.Starred) for a in callback.args[1:])
                    and all(k.arg is not None for k in callback.keywords)):
                args = [*callback.args[1:], *args]
                partial_kws = list(callback.keywords)
                callback = callback.args[0]
            if any(isinstance(arg, ast.Starred) for arg in args):
                continue
            runner = qualified(callback, scope)
            if ((runner in {"asyncio.run", "asyncio.Runner.instance.run", "asyncio.loop.run_until_complete"}
                 and len(args) == 1) or (runner == "asyncio.loop.run_forever" and not args)):
                yield expr, callback, "This callback attempts to enter another event loop on the active loop thread."
            if isinstance(callback, ast.Name) and callback in definitions:
                fn = definitions[callback]
                if accepts_arguments(ast.Call(func=callback, args=args, keywords=partial_kws), fn):
                    yield expr, fn, "An async callback returns a coroutine that the event loop will not await."
