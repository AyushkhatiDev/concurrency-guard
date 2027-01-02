"""Regression tests for CG-026 orphan create_task and CG-027 Redis check-then-set."""

from __future__ import annotations

from concurrency_guard.scanner.ast_rules import scan_source_code


def test_cg026_and_cg027_distinguish_unsafe_vs_safe_patterns() -> None:
    unsafe = """
import asyncio

async def spawn_orphan():
    asyncio.create_task(bg())

async def redis_race(redis, key: str):
    val = await redis.get(key)
    if not val:
        await redis.set(key, "1")
"""
    safe = """
import asyncio

async def spawn_group():
    async with asyncio.TaskGroup() as tg:
        tg.create_task(bg())

async def redis_atomic(redis, key: str):
    await redis.set(key, "1", nx=True)
"""
    bad_ids = {f.rule_id for f in scan_source_code(unsafe, "u.py")}
    assert {"CG-026", "CG-027"}.issubset(bad_ids)
    assert [f for f in scan_source_code(safe, "s.py") if f.rule_id in {"CG-026", "CG-027"}] == []
