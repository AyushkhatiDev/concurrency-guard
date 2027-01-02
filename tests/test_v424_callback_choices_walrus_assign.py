"""Regression tests for NamedExpr walrus extraction in callback_choices.assignment."""

from __future__ import annotations

import ast

from concurrency_guard.callback_choices import assignment


def test_callback_choices_assignment_extracts_walrus_target() -> None:
    stmt = ast.parse("(cb := my_handler)").body[0]
    extracted = assignment(stmt, "cb")
    assert isinstance(extracted, ast.Name)
    assert extracted.id == "my_handler"
    assert assignment(stmt, "other") is None
