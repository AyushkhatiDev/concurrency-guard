"""Regression tests for CG-003 N+1 query detection across comprehensions."""

from __future__ import annotations

from concurrency_guard.scanner.ast_rules import scan_source_code


def test_cg003_flags_list_comprehension_db_get_and_allows_batch_scalars() -> None:
    unsafe = """
async def load_many(db, ids: list[int]):
    return [await db.get(Wallet, i) for i in ids]
"""
    safe = """
from sqlalchemy import select
async def load_batch(db, ids: list[int]):
    return await db.scalars(select(Wallet).where(Wallet.id.in_(ids)))
"""
    assert any(f.rule_id == "CG-003" for f in scan_source_code(unsafe, "q1.py"))
    assert [f for f in scan_source_code(safe, "q2.py") if f.rule_id == "CG-003"] == []
