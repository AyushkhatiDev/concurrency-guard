"""Regression tests for AnnAssign shared mutation detection in SharedStateLockTransformer."""

from __future__ import annotations

import libcst as cst

from concurrency_guard.patcher.cst_fixer import SharedStateLockTransformer, _is_shared_mutation


def test_shared_state_transformer_wraps_annassign_attribute_mutation() -> None:
    source = """
cache: dict[str, int] = {}

async def writer(k: str) -> None:
    cache[k]: int = 1
"""
    mod = cst.parse_module(source)
    fn_stmt = mod.body[1]
    assert isinstance(fn_stmt, cst.FunctionDef)
    line = fn_stmt.body.body[0]
    assert isinstance(line, cst.SimpleStatementLine)
    assert _is_shared_mutation(line) is True

    transformed = mod.visit(SharedStateLockTransformer({"writer"}, asynchronous=True)).code
    assert "async with _cguard_async_lock:" in transformed
