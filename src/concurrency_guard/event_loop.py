"""Find synchronous event loop entry points in running coroutines."""
from __future__ import annotations

import ast
from collections.abc import Iterator

from concurrency_guard.async_rules import qualified
from concurrency_guard.discarded import reachable_statements


def nested_runs(function: ast.AsyncFunctionDef, names: dict[str, str]) -> Iterator[ast.Call]:
    contexts: dict[str, ast.With] = {}
    for stmt in reachable_statements(function.body):
        contexts = {key: owner for key, owner in contexts.items()
                    if stmt.lineno <= (owner.end_lineno or owner.lineno)}
        if isinstance(stmt, ast.With):
            for item in stmt.items:
                if (isinstance(item.optional_vars, ast.Name) and isinstance(item.context_expr, ast.Call)
                        and qualified(item.context_expr.func, names) == "asyncio.Runner"):
                    contexts[item.optional_vars.id] = stmt
        if isinstance(stmt, (ast.Assign, ast.AnnAssign, ast.AugAssign, ast.Delete, ast.For, ast.AsyncFor)) and contexts:
            for target in ast.walk(stmt):
                if isinstance(target, ast.Name) and isinstance(target.ctx, (ast.Store, ast.Del)):
                    contexts.pop(target.id, None)
        local_names = {**names, **dict.fromkeys(contexts, "asyncio.Runner.instance")} if contexts else names
        if isinstance(stmt, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        pending = list(ast.iter_child_nodes(stmt))
        while pending:
            node = pending.pop()
            if isinstance(node, ast.Lambda):
                pending.extend(arg for arg in [*node.args.defaults, *node.args.kw_defaults] if arg is not None)
                continue
            if isinstance(node, ast.GeneratorExp):
                pending.append(node.generators[0].iter)
                continue
            if isinstance(node, (ast.stmt, ast.ExceptHandler)):
                continue
            if isinstance(node, ast.IfExp) and isinstance(node.test, ast.Constant):
                pending.append(node.body if node.test.value else node.orelse)
                continue
            if isinstance(node, ast.BoolOp):
                for operand in node.values:
                    pending.append(operand)
                    if isinstance(operand, ast.Constant) and bool(operand.value) == isinstance(node.op, ast.Or):
                        break
                continue
            if isinstance(node, ast.Call) and _enters_loop(node, local_names):
                yield node
            pending.extend(ast.iter_child_nodes(node))


def _enters_loop(call: ast.Call, names: dict[str, str]) -> bool:
    if qualified(call.func, names) in {
        "asyncio.run", "asyncio.runners.run", "asyncio.loop.run_until_complete",
        "asyncio.loop.run_forever", "asyncio.Runner.instance.run",
    }:
        return True
    if not isinstance(call.func, ast.Attribute) or not isinstance(call.func.value, ast.Call):
        return False
    factory = qualified(call.func.value.func, names)
    if factory == "asyncio.Runner":
        return call.func.attr == "run"
    return factory in {"asyncio.get_running_loop", "asyncio.get_event_loop"} and call.func.attr in {
        "run_forever", "run_until_complete",
    }
