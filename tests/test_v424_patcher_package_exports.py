"""Regression tests for concurrency_guard.patcher package exports."""

from __future__ import annotations

import concurrency_guard.patcher as patcher_pkg


def test_patcher_package_exports_all_cst_transformers() -> None:
    expected = {
        "AsyncSleepTransformer",
        "DjangoFExpressionTransformer",
        "DjangoSelectForUpdateTransformer",
        "FileLockTransformer",
        "SharedStateLockTransformer",
        "TransactionOnCommitTransformer",
    }
    assert expected.issubset(set(patcher_pkg.__all__))
    for name in expected:
        assert hasattr(patcher_pkg, name)
