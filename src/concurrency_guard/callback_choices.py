"""Bounded callback alternatives for advisory diagnostics only."""
from __future__ import annotations

import ast


def candidates(value: ast.expr) -> list[ast.expr]:
    pending = [value]
    choices: list[ast.expr] = []
    for _ in range(64):
        if not pending:
            return choices
        item = pending.pop()
        if isinstance(item, ast.IfExp):
            if isinstance(item.test, ast.Constant):
                pending.append(item.body if item.test.value else item.orelse)
            else:
                pending.extend([item.orelse, item.body])
        elif (isinstance(item, ast.Subscript) and isinstance(item.value, (ast.List, ast.Tuple))
              and isinstance(item.slice, ast.Name) and len(item.value.elts) <= 32
              and not any(isinstance(v, ast.Starred) for v in item.value.elts)):
            pending.extend(reversed(item.value.elts))
        else:
            choices.append(item)
    return []


def possible_handler(value: ast.expr, definitions: dict[ast.Name, ast.AsyncFunctionDef]) -> ast.AsyncFunctionDef | None:
    options = candidates(value)
    if len(options) < 2:
        return None
    return next((definitions[n] for n in options if isinstance(n, ast.Name) and n in definitions), None)
