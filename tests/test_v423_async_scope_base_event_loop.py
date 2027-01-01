"""Regression tests for async_scope BaseEventLoop canonicalization and partial unwrapping."""

from __future__ import annotations

import ast

from concurrency_guard.async_scope import qualified


def test_async_scope_canonicalizes_abstract_and_base_event_loop() -> None:
    aliases = {
        "AbstractEventLoop": "asyncio.events.AbstractEventLoop",
        "BaseEventLoop": "asyncio.BaseEventLoop",
        "functools": "functools",
        "asyncio": "asyncio",
    }
    expr1 = ast.parse("AbstractEventLoop.create_task", mode="eval").body
    expr2 = ast.parse("BaseEventLoop.call_soon_threadsafe", mode="eval").body
    partial_expr = ast.parse("functools.partial(asyncio.run, task)", mode="eval").body

    assert qualified(expr1, aliases) == "asyncio.loop.create_task"
    assert qualified(expr2, aliases) == "asyncio.loop.call_soon_threadsafe"
    assert qualified(partial_expr, aliases) == "asyncio.run"
