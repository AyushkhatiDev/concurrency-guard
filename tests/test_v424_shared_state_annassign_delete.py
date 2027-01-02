"""Regression tests for shared_writes AnnAssign and Delete mutation events."""

from __future__ import annotations

import ast

from concurrency_guard.shared_state import shared_writes


def test_shared_writes_detects_annassign_and_delete_across_await() -> None:
    source = """
import asyncio

CACHE: dict[str, int] = {}

async def update_entry(key: str) -> None:
    cur = CACHE.get(key, 0)
    await asyncio.sleep(0)
    CACHE[key]: int = cur + 1

async def prune_entry(key: str) -> None:
    cur = CACHE.get(key, 0)
    await asyncio.sleep(0)
    del CACHE[key]
"""
    hits = {(fn, res) for _, fn, res in shared_writes(ast.parse(source))}
    assert ("update_entry", "CACHE") in hits
    assert ("prune_entry", "CACHE") in hits
