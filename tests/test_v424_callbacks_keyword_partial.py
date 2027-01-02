"""Regression tests for callback=functools.partial(...) keyword detection in callbacks."""

from __future__ import annotations

import ast

from concurrency_guard.callbacks import invalid_callbacks
from concurrency_guard.discarded import coroutine_scopes


def test_invalid_callbacks_detects_partial_passed_via_callback_kwarg() -> None:
    source = """
import asyncio
import functools

async def task(user_id: int) -> None:
    pass

def schedule() -> None:
    loop = asyncio.get_running_loop()
    loop.call_soon(callback=functools.partial(task, user_id=7))
"""
    tree = ast.parse(source)
    callbacks: dict[ast.Name, ast.AsyncFunctionDef] = {}
    matched: list[str] = []
    for scope, _ in coroutine_scopes(tree, callbacks=callbacks):
        if isinstance(scope, ast.FunctionDef) and scope.name == "schedule":
            names = {"asyncio": "asyncio", "functools": "functools", "loop": "asyncio.loop"}
            for _call, target, _msg in invalid_callbacks(scope, names, callbacks):
                if isinstance(target, ast.AsyncFunctionDef):
                    matched.append(target.name)
    assert matched == ["task"]
