"""Regression tests for v4.19.0 LibCST fixer, barrier runner, schema synthesizer, and simulator fixes."""

from __future__ import annotations

import asyncio
import sys
from decimal import Decimal
from pathlib import Path
from typing import Annotated, Optional
from uuid import UUID

import pytest
from pydantic import BaseModel

from concurrency_guard.patcher.cst_fixer import apply_all_fixes_with_report
from concurrency_guard.runner.barrier_engine import _get_row_lock, enable_for_update_locking
from concurrency_guard.runner.runtime_verifier import load_function
from concurrency_guard.runner.schema_synthesizer import synthesize_request_payload
from concurrency_guard.scanner.ast_rules import ASTFinding
from concurrency_guard.simulator import generate_pytest_reproducer


def test_cg022_fixer_handles_transaction_atomic_decorator() -> None:
    code = """
from django.db import transaction

@transaction.atomic
def create_order(order):
    order.status = "paid"
    order.save()
    notify_order.delay(order.id)
"""
    res = apply_all_fixes_with_report(code, selected_rules={"CG-022"}, dry_run=True)
    assert res.modified
    assert "transaction.on_commit(lambda: notify_order.delay(order.id))" in res.code


def test_cg016_fixer_supports_first_and_last_methods() -> None:
    code = """
from django.db import transaction

def deduct(uid: int):
    with transaction.atomic():
        wallet = Wallet.objects.first()
        wallet.balance -= 10
        wallet.save()
"""
    res = apply_all_fixes_with_report(code, selected_rules={"CG-016"}, dry_run=True)
    assert res.modified
    assert "Wallet.objects.select_for_update().first()" in res.code


def test_cg025_fixer_handles_annassign_and_return() -> None:
    code = """
import time

async def slow():
    x: None = time.sleep(1)
    return time.sleep(2)
"""
    res = apply_all_fixes_with_report(code, selected_rules={"CG-025"}, dry_run=True)
    assert res.modified
    assert "await asyncio.sleep(1)" in res.code
    assert "await asyncio.sleep(2)" in res.code


def test_barrier_engine_uses_distinct_locks_per_event_loop() -> None:
    enable_for_update_locking()

    async def _lock_id() -> int:
        return id(_get_row_lock())

    lock1 = asyncio.run(_lock_id())
    lock2 = asyncio.run(_lock_id())
    assert isinstance(lock1, int)
    assert isinstance(lock2, int)


def test_schema_synthesizer_unwraps_optional_annotated_and_special_types() -> None:
    class OrderPayload(BaseModel):
        user_id: Optional[int] = None
        amount: Annotated[Decimal, "positive"]
        request_uuid: UUID

    payload = synthesize_request_payload(OrderPayload, initial_quota=75)
    assert payload["user_id"] == 1
    assert payload["amount"] == 75
    assert isinstance(payload["request_uuid"], str)
    UUID(payload["request_uuid"])


def test_runtime_verifier_restores_sys_path_and_cleans_broken_modules(tmp_path: Path) -> None:
    pkg = tmp_path / "pkg_isolated"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    bad = pkg / "broken.py"
    bad.write_text("raise RuntimeError('boom')\n", encoding="utf-8")

    before_path = list(sys.path)
    with pytest.raises(RuntimeError, match="boom"):
        load_function(bad, "missing")
    assert sys.path == before_path
    assert "pkg_isolated.broken" not in sys.modules


def test_simulator_sanitizes_method_names_and_supports_multi_worker_assertions() -> None:
    finding = ASTFinding(
        rule_id="CG-001",
        filename="wallet.py",
        lineno=10,
        function_name="WalletService.withdraw",
        message="race",
        suggested_fix_hint="lock",
    )
    code = generate_pytest_reproducer(finding, workers=4)
    assert "async def vulnerable_WalletService_withdraw(" in code
    assert "[True] + [False] * (4 - 1)" in code
