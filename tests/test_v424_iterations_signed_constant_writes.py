"""Regression tests for signed integer literal assignments in repeats_fixed_writes."""

from __future__ import annotations

import ast

from concurrency_guard.iterations import repeats_fixed_writes


def test_repeats_fixed_writes_handles_unary_negative_integer_constant() -> None:
    loop = ast.parse("for i in range(4):\n    status = -1\n").body[0]
    assert isinstance(loop, ast.For)
    assert repeats_fixed_writes(loop.body, {}) is True
