"""Regression tests for CG-023 Django asave() commits and AnnAssign mutations."""

from __future__ import annotations

from concurrency_guard.scanner.ast_rules import scan_source_code


def test_cg023_flags_asave_and_annassign_in_retryable_task() -> None:
    source = """
from celery import shared_task

@shared_task(autoretry_for=(Exception,), max_retries=3)
async def sync_wallet(wallet):
    wallet.status: str = "synced"
    await wallet.asave()
"""
    findings = scan_source_code(source, "tasks.py")
    assert any(f.rule_id == "CG-023" and f.function_name == "sync_wallet" for f in findings)
