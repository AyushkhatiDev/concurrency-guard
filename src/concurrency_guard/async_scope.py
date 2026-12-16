"""Resolve stable Python bindings without importing the scanned module."""
from __future__ import annotations

import ast
from collections import Counter
from collections.abc import Iterator


def scope_nodes(scope: ast.Module | ast.FunctionDef | ast.AsyncFunctionDef) -> Iterator[ast.AST]:
    """Visit executable bindings in this scope without descending into child definitions."""
    pending: list[ast.AST] = list(reversed(scope.body))
    while pending:
        node = pending.pop()
        yield node
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            # Iteration variables belong to the implicit comprehension scope.
            yield from (child for child in ast.walk(node) if isinstance(child, ast.NamedExpr))
            continue
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            pending.extend(reversed(list(ast.iter_child_nodes(node))))


def stable_names(scope: ast.Module | ast.FunctionDef | ast.AsyncFunctionDef, inherited: dict[str, str]) -> dict[str, str]:
    names = inherited.copy()
    direct = set(scope.body)
    imports: dict[str, set[str]] = {}
    shadowed = ({arg.arg for arg in [*scope.args.posonlyargs, *scope.args.args, *scope.args.kwonlyargs,
                                      scope.args.vararg, scope.args.kwarg] if arg is not None}
                if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)) else set())
    nodes = list(scope_nodes(scope))
    declarations = {node.target for node in nodes if isinstance(node, ast.AnnAssign) and node.value is None}
    for node in nodes:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                local = alias.asname or alias.name.partition(".")[0]
                if isinstance(node, ast.Import):
                    target = alias.name if alias.asname else local
                else:
                    target = "." * node.level + (node.module or "") + "." + alias.name
                imports.setdefault(local, set()).add(target if node in direct else "")
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            if node not in declarations or isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.id not in imports:
                shadowed.add(node.id)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            shadowed.add(node.name)
        elif isinstance(node, ast.NamedExpr) and isinstance(node.target, ast.Name):
            shadowed.add(node.target.id)
        elif type(node).__name__ in {"MatchAs", "MatchStar", "MatchMapping"}:
            capture = getattr(node, "name", None) or getattr(node, "rest", None)
            if capture:
                shadowed.add(capture)
        elif isinstance(node, ast.ExceptHandler) and node.name:
            shadowed.add(node.name)
    for name, targets in imports.items():
        names[name] = next(iter(targets)) if len(targets) == 1 else ""
    names.update(dict.fromkeys(shadowed, ""))
    writes = Counter(n.id for n in nodes if isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del)))
    excluded = {n.name for n in nodes if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.ExceptHandler))}
    for stmt in scope.body:
        if not isinstance(stmt, ast.Assign):
            continue
        source = stmt.value
        binding: str | None
        if (isinstance(source, ast.Call) and isinstance(source.func, ast.Attribute)
                and isinstance(source.func.value, ast.Name) and names.get(source.func.value.id) == "asyncio"
                and source.func.attr in {"get_running_loop", "get_event_loop"}):
            binding = "asyncio.loop"
        elif (isinstance(source, ast.Call) and isinstance(source.func, ast.Attribute)
              and isinstance(source.func.value, ast.Name) and names.get(source.func.value.id) == "asyncio"
              and source.func.attr == "Runner"):
            binding = "asyncio.Runner.instance"
        elif isinstance(source, ast.Name):
            binding = names.get(source.id)
        elif isinstance(source, ast.Attribute) and isinstance(source.value, ast.Name):
            binding = f"{names.get(source.value.id, '')}.{source.attr}"
        else:
            continue
        if binding not in {"asyncio.Runner.instance", "asyncio.loop", "asyncio.ensure_future", "asyncio.run", "asyncio.wait_for", "asyncio.shield", "asyncio.gather", "asyncio.create_task", "asyncio.TaskGroup"}:
            continue
        for assigned in stmt.targets:
            if (isinstance(assigned, ast.Name) and writes[assigned.id] == 1
                    and assigned.id not in imports and assigned.id not in excluded):
                names[assigned.id] = binding
    return names
