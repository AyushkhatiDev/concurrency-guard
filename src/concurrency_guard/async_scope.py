"""Resolve stable Python bindings without importing the scanned module."""
from __future__ import annotations

import ast
from collections.abc import Iterator


def scope_nodes(scope: ast.Module | ast.FunctionDef | ast.AsyncFunctionDef) -> Iterator[ast.AST]:
    """Visit executable bindings in this scope without descending into child definitions."""
    pending: list[ast.AST] = list(reversed(scope.body))
    while pending:
        node = pending.pop()
        yield node
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            pending.extend(reversed(list(ast.iter_child_nodes(node))))


def stable_names(scope: ast.Module | ast.FunctionDef | ast.AsyncFunctionDef, inherited: dict[str, str]) -> dict[str, str]:
    names = inherited.copy()
    if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
        args = scope.args
        for arg in [*args.posonlyargs, *args.args, *args.kwonlyargs, args.vararg, args.kwarg]:
            if arg is not None:
                names[arg.arg] = ""
    direct = set(scope.body)
    imports: dict[str, set[str]] = {}
    shadowed = {name for name, target in names.items() if not target}
    for node in scope_nodes(scope):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                local = alias.asname or alias.name.partition(".")[0]
                if isinstance(node, ast.Import):
                    target = alias.name if alias.asname else local
                else:
                    target = "." * node.level + (node.module or "") + "." + alias.name
                imports.setdefault(local, set()).add(target if node in direct else "")
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            shadowed.add(node.id)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            shadowed.add(node.name)
        elif type(node).__name__ in {"MatchAs", "MatchStar", "MatchMapping"}:
            capture = getattr(node, "name", None) or getattr(node, "rest", None)
            if capture:
                shadowed.add(capture)
        elif isinstance(node, ast.ExceptHandler) and node.name:
            shadowed.add(node.name)
    for name, targets in imports.items():
        names[name] = next(iter(targets)) if len(targets) == 1 else ""
    names.update(dict.fromkeys(shadowed, ""))
    return names
