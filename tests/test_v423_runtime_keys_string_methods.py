"""Regression tests for lstrip, rstrip, and title folding in runtime_keys."""

from __future__ import annotations

import ast

from concurrency_guard.runtime_keys import literal_key


def test_runtime_keys_folds_lstrip_rstrip_and_title() -> None:
    names: dict[str, str] = {}
    assert literal_key(ast.parse("'  alpha'.lstrip()", mode="eval").body, names) == "alpha"
    assert literal_key(ast.parse("'beta  '.rstrip()", mode="eval").body, names) == "beta"
    assert literal_key(ast.parse("'job task'.title()", mode="eval").body, names) == "Job Task"
