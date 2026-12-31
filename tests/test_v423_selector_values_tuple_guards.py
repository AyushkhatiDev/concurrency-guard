"""Regression tests for tuple prefixes/suffixes in selector_values.string_guard."""

from __future__ import annotations

import ast

from concurrency_guard.runtime_keys import PREFIX
from concurrency_guard.selector_values import string_guard


def test_string_guard_filters_tuple_prefixes_and_suffixes() -> None:
    choices = frozenset({
        PREFIX + "run_fast",
        PREFIX + "safe_op",
        PREFIX + "skip_item",
    })
    prefix_call = ast.parse("x.startswith(('run_', 'skip_'))", mode="eval").body
    assert isinstance(prefix_call, ast.Call)

    matched = string_guard(prefix_call, choices, True)
    rejected = string_guard(prefix_call, choices, False)
    assert matched == frozenset({PREFIX + "run_fast", PREFIX + "skip_item"})
    assert rejected == frozenset({PREFIX + "safe_op"})
