"""Regression tests for CG-011 and CG-012 non-atomic cache patterns."""

from __future__ import annotations

from concurrency_guard.scanner.ast_rules import scan_source_code


def test_cg011_and_cg012_flag_non_atomic_redis_and_memcache_sequences() -> None:
    source = """
def update_caches(redis_client, memcache_client):
    if not redis_client.get("k"):
        redis_client.set("k", "1")
    cur = memcache_client.get("counter")
    memcache_client.set("counter", (cur or 0) + 1)
"""
    ids = {f.rule_id for f in scan_source_code(source, "cache_ops.py")}
    assert "CG-011" in ids
    assert "CG-012" in ids
