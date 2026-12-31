"""Regression tests for callback_contracts Starred partial safety."""

from __future__ import annotations

import ast

from concurrency_guard.callback_contracts import sync_hooks
from concurrency_guard.discarded import coroutine_scopes


def test_sync_hooks_ignores_starred_functools_partial() -> None:
    source = """
import functools
import threading

async def handler(x: int) -> None:
    pass

def schedule(args: tuple[object, ...]) -> None:
    threading.Thread(target=functools.partial(*args)).start()
"""
    tree = ast.parse(source)
    callbacks: dict[ast.Name, ast.AsyncFunctionDef] = {}
    for scope, _calls in coroutine_scopes(tree, callbacks=callbacks):
        if isinstance(scope, ast.FunctionDef) and scope.name == "schedule":
            names = {"threading": "threading", "functools": "functools"}
            results = list(sync_hooks(scope, names, callbacks, {}))
            assert results == []
