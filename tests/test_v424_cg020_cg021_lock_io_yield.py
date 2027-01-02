"""Regression tests for CG-020 network I/O under lock and CG-021 generator yield under lock."""

from __future__ import annotations

from concurrency_guard.scanner.ast_rules import scan_source_code


def test_cg020_and_cg021_detect_network_io_and_yield_inside_lock() -> None:
    src20 = """
async def fetch_under_lock(lock, requests):
    async with lock:
        return requests.get("https://example.com")
"""
    src21 = """
def stream_locked(lock, items):
    with lock:
        for item in items:
            yield item
"""
    assert any(f.rule_id == "CG-020" for f in scan_source_code(src20, "net.py"))
    assert any(f.rule_id == "CG-021" for f in scan_source_code(src21, "gen.py"))
