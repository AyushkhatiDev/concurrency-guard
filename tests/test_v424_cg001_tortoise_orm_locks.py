"""Regression tests for CG-001 Tortoise ORM unlocked vs select_for_update queries."""

from __future__ import annotations

from concurrency_guard.scanner.ast_rules import scan_source_code


def test_cg001_tortoise_orm_filter_first_and_select_for_update() -> None:
    unsafe = """
async def debit_tortoise(uid: int) -> None:
    account = await Account.filter(id=uid).first()
    account.balance -= 10
    await account.save()
"""
    safe = """
async def debit_tortoise_safe(uid: int) -> None:
    account = await Account.filter(id=uid).select_for_update().first()
    account.balance -= 10
    await account.save()
"""
    assert any(f.rule_id == "CG-001" for f in scan_source_code(unsafe, "t1.py"))
    assert [f for f in scan_source_code(safe, "t2.py") if f.rule_id == "CG-001"] == []
