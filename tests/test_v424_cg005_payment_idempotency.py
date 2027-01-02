"""Regression tests for CG-005 payment mutation without idempotency_key."""

from __future__ import annotations

from concurrency_guard.scanner.ast_rules import scan_source_code


def test_cg005_flags_celery_retry_side_effect_without_idempotency_key() -> None:
    unsafe = """
from celery import shared_task

@shared_task(autoretry_for=(Exception,))
def sync_charge(api, order_id: str):
    return api.post(f"/charge/{order_id}")
"""
    safe = """
from celery import shared_task

@shared_task(autoretry_for=(Exception,))
def sync_charge_safe(api, order_id: str, idempotency_key: str):
    return api.post(f"/charge/{order_id}", headers={"Idempotency-Key": idempotency_key})
"""
    assert any(f.rule_id == "CG-005" for f in scan_source_code(unsafe, "p1.py"))
    assert [f for f in scan_source_code(safe, "p2.py") if f.rule_id == "CG-005"] == []
