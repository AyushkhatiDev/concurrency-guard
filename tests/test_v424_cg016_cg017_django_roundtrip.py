"""Regression tests for Django CG-016 and CG-017 LibCST auto-fix idempotency."""

from __future__ import annotations

from concurrency_guard.patcher.cst_fixer import apply_all_fixes_with_report
from concurrency_guard.scanner.ast_rules import scan_source_code


def test_django_cg016_and_cg017_fix_and_reverify_cleanly() -> None:
    src = """
from django.db import transaction

def increment_balance(uid: int) -> None:
    with transaction.atomic():
        wallet = Wallet.objects.get(id=uid)
        wallet.balance += 10
        wallet.save()
"""
    res = apply_all_fixes_with_report(src, rules={"CG-016", "CG-017"}, dry_run=True)
    assert res.modified is True
    assert "select_for_update()" in res.code or "F(" in res.code
    remaining = [f for f in scan_source_code(res.code, "dj.py") if f.rule_id in {"CG-016", "CG-017"}]
    assert remaining == []
