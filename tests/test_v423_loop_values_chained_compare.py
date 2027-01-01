"""Regression tests for full chained comparison evaluation in loop_values."""

from __future__ import annotations

import ast

from concurrency_guard.loop_values import compare


def test_loop_values_compare_evaluates_full_chained_bounds() -> None:
    values = {"i": frozenset({"scalar:5"})}
    true_chain = ast.parse("0 <= i < 10", mode="eval").body
    false_upper = ast.parse("0 <= i < 4", mode="eval").body
    false_lower = ast.parse("10 <= i < 20", mode="eval").body

    assert isinstance(true_chain, ast.Compare)
    assert isinstance(false_upper, ast.Compare)
    assert isinstance(false_lower, ast.Compare)

    assert compare(true_chain, values) is True
    assert compare(false_upper, values) is False
    assert compare(false_lower, values) is False
