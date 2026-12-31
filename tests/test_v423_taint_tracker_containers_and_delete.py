"""Regression tests for taint_tracker collections sources, comprehensions, and Delete sinks."""

from __future__ import annotations

from concurrency_guard.scanner.taint_tracker import find_tainted_shared_state_mutations_in_source


def test_taint_tracker_flags_deque_comprehension_and_delete_sinks() -> None:
    source = """
from collections import deque

PENDING = deque()
INDEX = {k: 0 for k in range(3)}

async def process(key: str) -> None:
    PENDING.appendleft(key)
    del INDEX[key]
"""
    findings = find_tainted_shared_state_mutations_in_source(source, "worker.py")
    lines = {f.lineno for f in findings}
    assert len(lines) == 2
