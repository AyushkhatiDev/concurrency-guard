"""Regression tests for reversed() and iter() cardinality propagation."""

from __future__ import annotations

import ast

from concurrency_guard.iterations import cardinality, empty_builtin


def test_cardinality_and_empty_builtin_handle_reversed_and_iter() -> None:
    names = {"reversed": "reversed", "iter": "iter", "itertools": "itertools"}
    rev_empty = ast.parse("reversed(())", mode="eval").body
    iter_empty = ast.parse("iter([])", mode="eval").body
    rev_nonempty = ast.parse("reversed([1, 2, 3])", mode="eval").body

    assert cardinality(rev_empty, names) == 0
    assert cardinality(iter_empty, names) == 0
    assert cardinality(rev_nonempty, names) == 3
    assert empty_builtin(rev_empty, names) is True
    assert empty_builtin(iter_empty, names) is True
