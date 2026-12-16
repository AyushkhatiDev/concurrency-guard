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
            if isinstance(node, ast.Call) and qualified(node.func, names) == "asyncio.run":
                yield node
            pending.extend(ast.iter_child_nodes(node))
