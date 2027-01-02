"""Regression tests for integer Dict subscript resolution in async_scope.qualified."""

from __future__ import annotations

import ast

from concurrency_guard.async_scope import qualified


def test_qualified_resolves_integer_dict_keys_without_bool_collision() -> None:
    aliases = {"asyncio": "asyncio", "safe": "safe"}
    expr_int = ast.parse("{0: asyncio.run, 1: safe}[0]", mode="eval").body
    expr_bool = ast.parse("{0: asyncio.run}[False]", mode="eval").body
    assert qualified(expr_int, aliases) == "asyncio.run"
    assert qualified(expr_bool, aliases) == ""
