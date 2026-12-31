"""Regression tests for TransactionOnCommitTransformer nested decorator state stack."""

from __future__ import annotations

import libcst as cst

from concurrency_guard.patcher.cst_fixer import TransactionOnCommitTransformer


def test_transaction_on_commit_restores_atomic_decorator_after_nested_def() -> None:
    source = """
from django.db import transaction

@transaction.atomic
def create_order(order_id: int) -> None:
    def format_payload() -> int:
        return order_id
    send_email.delay(format_payload())
"""
    transformed = cst.parse_module(source).visit(
        TransactionOnCommitTransformer({"create_order"})
    ).code
    assert "transaction.on_commit(lambda: send_email.delay(format_payload()))" in transformed
