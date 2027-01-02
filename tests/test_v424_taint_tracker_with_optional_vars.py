"""Regression tests for taint_tracker with-statement optional_vars rebinding."""

from __future__ import annotations

from concurrency_guard.scanner.taint_tracker import find_tainted_shared_state_mutations_in_source


def test_taint_tracker_updates_and_clears_with_optional_vars() -> None:
    source = """
GLOBAL_CACHE = {}

async def worker(k: str) -> None:
    alias = GLOBAL_CACHE
    with local_ctx() as alias:
        alias[k] = 1
"""
    findings = find_tainted_shared_state_mutations_in_source(source, "with_taint.py")
    assert findings == []
