"""Regression tests for callbacks partial keyword forwarding."""

from __future__ import annotations

import ast

from concurrency_guard.callbacks import invalid_callbacks
from concurrency_guard.discarded import coroutine_scopes


def test_invalid_callbacks_catches_functools_partial_with_keywords() -> None:
    source = """
import asyncio
import functools

async def worker(flag: bool) -> None:
    pass

def trigger() -> None:
    loop = asyncio.get_running_loop()
    loop.call_soon(functools.partial(worker, flag=True))
"""
    tree = ast.parse(source)
    callbacks: dict[ast.Name, ast.AsyncFunctionDef] = {}
    found: list[str] = []
    for scope, _calls in coroutine_scopes(tree, callbacks=callbacks):
        if isinstance(scope, ast.FunctionDef) and scope.name == "trigger":
            names = {"asyncio": "asyncio", "functools": "functools", "loop": "asyncio.loop"}
            for _call, target, _msg in invalid_callbacks(scope, names, callbacks):
                if isinstance(target, ast.AsyncFunctionDef):
                    found.append(target.name)
    assert found == ["worker"]
