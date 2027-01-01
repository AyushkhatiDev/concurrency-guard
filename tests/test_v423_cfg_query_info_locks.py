"""Regression tests for cfg.query_info lock detection on get(with_for_update=True) and select_for_update."""

from __future__ import annotations

import ast

from concurrency_guard.cfg import query_info


def test_cfg_query_info_detects_with_for_update_kwarg_and_select_for_update() -> None:
    get_stmt = ast.parse("w = await db.get(Wallet, uid, with_for_update=True)").body[0]
    model1, locked1, exec1 = query_info(get_stmt, {})
    assert model1 == "Wallet"
    assert locked1 is True
    assert exec1 is True

    django_stmt = ast.parse("w = Wallet.objects.select_for_update().get(id=uid)").body[0]
    _model2, locked2, exec2 = query_info(django_stmt, {})
    assert locked2 is True
    assert exec2 is True
