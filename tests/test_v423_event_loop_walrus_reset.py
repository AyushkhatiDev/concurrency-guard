"""Regression tests for walrus Runner reassignment invalidation in event_loop."""

from __future__ import annotations

import ast

from concurrency_guard.event_loop import nested_runs


def test_event_loop_clears_runner_context_after_walrus_rebind() -> None:
    source = """
import asyncio

async def worker() -> None:
    runner = asyncio.Runner()
    if (runner := safe_box()):
        runner.run(other())
"""
    fn = ast.parse(source).body[1]
    assert isinstance(fn, ast.AsyncFunctionDef)
    calls = list(nested_runs(fn, {"asyncio": "asyncio"}))
    assert calls == []
