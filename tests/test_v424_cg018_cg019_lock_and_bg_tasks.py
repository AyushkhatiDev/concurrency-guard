"""Regression tests for CG-018 unsafe Redis lock release and CG-019 session leak."""

from __future__ import annotations

from concurrency_guard.scanner.ast_rules import scan_source_code


def test_cg018_and_cg019_detect_unsafe_lock_delete_and_background_session_leak() -> None:
    src18 = """
def unlock(redis_client):
    redis_client.delete("lock:order:1")
"""
    src19 = """
async def create_order(db, background_tasks):
    background_tasks.add_task(send_email, db)
"""
    assert any(f.rule_id == "CG-018" for f in scan_source_code(src18, "l.py"))
    assert any(f.rule_id == "CG-019" for f in scan_source_code(src19, "bg.py"))
