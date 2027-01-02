"""Regression tests for CG-004 flush() inside IntegrityError try/except guard."""

from __future__ import annotations

from concurrency_guard.scanner.ast_rules import scan_source_code


def test_cg004_allows_flush_wrapped_in_integrity_error_handler() -> None:
    safe = """
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

async def create_user(db, email: str):
    existing = (await db.execute(select(User).where(User.email == email))).scalar_one_or_none()
    if existing is None:
        try:
            db.add(User(email=email))
            await db.flush()
        except IntegrityError:
            await db.rollback()
"""
    assert [f for f in scan_source_code(safe, "u.py") if f.rule_id == "CG-004"] == []
