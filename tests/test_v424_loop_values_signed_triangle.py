"""Regression tests for unary signed integers in loop_values.triangle."""

from __future__ import annotations

import ast

from concurrency_guard.loop_values import triangle


def test_triangle_accepts_unary_signed_integer_constant() -> None:
    stmt = ast.parse(
        "for i in range(4):\n"
        "    for j in range(i):\n"
        "        if i + j == 2:\n"
        "            hit = -1\n"
    ).body[0]
    assert isinstance(stmt, ast.For)
    res = triangle(stmt, range(4), {"range": "range"})
    assert res is not None
    assert res[2] is not None
