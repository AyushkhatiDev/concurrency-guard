"""Regression tests for v4.20.0 iteration, loop summary, and key-folding hardening."""
from __future__ import annotations

import ast

from concurrency_guard.iterations import cardinality, empty_builtin
from concurrency_guard.loop_summaries import nested
from concurrency_guard.loop_values import leading_control, number
from concurrency_guard.runtime_keys import literal_key
from concurrency_guard.selector_values import truth_of


def test_iterations_recognizes_sorted_reverse_and_composed_empty_adapters() -> None:
    """sorted(..., reverse=True) and list(itertools.repeat(x, 0)) evaluate to 0-trip."""
    names = {"itertools": "itertools", "sorted": "sorted", "list": "list"}

    sorted_expr = ast.parse("sorted([], reverse=True)", mode="eval").body
    assert empty_builtin(sorted_expr, names) is True

    composed = ast.parse("list(itertools.repeat('a', 0))", mode="eval").body
    assert empty_builtin(composed, names) is True
    assert cardinality(ast.parse("itertools.repeat('a', 0)", mode="eval").body, names) == 0


def test_loop_values_bitwise_shifts_invert_and_reversed_leading_control() -> None:
    """Scalar evaluator supports bitwise/shift/invert ops and reversed exit guards."""
    bindings = {"mask": frozenset({"scalar:6"}), "shift": frozenset({"scalar:2"})}
    assert number(ast.parse("(mask | 1) ^ 2", mode="eval").body, bindings) == ((6 | 1) ^ 2)
    assert number(ast.parse("mask << shift", mode="eval").body, bindings) == (6 << 2)
    assert number(ast.parse("mask >> 1", mode="eval").body, bindings) == (6 >> 1)
    assert number(ast.parse("~mask", mode="eval").body, bindings) == (~6)
    # Reject absurd shift counts safely
    assert number(ast.parse("1 << 9999", mode="eval").body, {}) is None

    loop_stmt = ast.parse(
        "for i in range(5):\n"
        "    if 2 < i:\n"
        "        break\n"
    ).body[0]
    assert isinstance(loop_stmt, ast.For)
    assert leading_control(loop_stmt) is not None


def test_loop_summaries_supports_two_arg_zero_based_nested_range() -> None:
    """nested() summarizes triangular loops written as range(0, i)."""
    loop_stmt = ast.parse(
        "for i in range(4):\n"
        "    for j in range(0, i):\n"
        "        total += 1\n"
    ).body[0]
    assert isinstance(loop_stmt, ast.For)
    summary = nested(loop_stmt, range(4), {"total": frozenset({"scalar:0"})}, {"range": "range"})
    assert summary is not None
    assert summary["total"] == 6


def test_runtime_keys_and_selector_values_float_and_case_transforms() -> None:
    """literal_key folds .upper()/.capitalize()/.swapcase() and truth_of handles floats."""
    assert literal_key(ast.parse("'run'.upper()", mode="eval").body, {}) == "run".upper()
    assert literal_key(ast.parse("'rUN'.capitalize()", mode="eval").body, {}) == "Run"
    assert literal_key(ast.parse("'RuN'.swapcase()", mode="eval").body, {}) == "rUn"

    assert truth_of("scalar:0.0") is False
    assert truth_of("scalar:-0.0") is False
    assert truth_of("scalar:2.5") is True
    assert truth_of("scalar:not_a_num") is None
