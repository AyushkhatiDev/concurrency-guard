"""Find synchronous event loop entry points in running coroutines."""
from __future__ import annotations

import ast
from collections.abc import Iterator

from concurrency_guard.async_rules import qualified
from concurrency_guard.discarded import reachable_statements


def nested_runs(function: ast.AsyncFunctionDef, names: dict[str, str]) -> Iterator[ast.Call]:
    for stmt in reachable_statements(function.body):
        if isinstance(stmt, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        pending = list(ast.iter_child_nodes(stmt))
        while pending:
            node = pending.pop()
            if isinstance(node, (ast.stmt, ast.ExceptHandler, ast.Lambda, ast.GeneratorExp)):
                continue
            if isinstance(node, ast.Call):
                callee = qualified(node.func, names)
                if callee in {"asyncio.run", "asyncio.runners.run", "asyncio.loop.run_until_complete", "asyncio.loop.run_forever"}:
                    yield node
                elif (isinstance(node.func, ast.Attribute) and node.func.attr == "run"
                      and isinstance(node.func.value, ast.Call) and qualified(node.func.value.func, names) == "asyncio.Runner"):
                    yield node
                elif (isinstance(node.func, ast.Attribute) and node.func.attr in {"run_until_complete", "run_forever"}
                      and isinstance(node.func.value, ast.Call)
                      and qualified(node.func.value.func, names) in {"asyncio.get_running_loop", "asyncio.get_event_loop"}):
                    yield node
            pending.extend(ast.iter_child_nodes(node))
