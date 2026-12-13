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
    for node in scope_nodes(scope):
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            names[node.id] = ""
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names[node.name] = ""
        elif isinstance(node, ast.ExceptHandler) and node.name:
            names[node.name] = ""
    return names
