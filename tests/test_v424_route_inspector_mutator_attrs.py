"""Regression tests for collection mutator attribute extraction in route_inspector."""

from __future__ import annotations

import ast

from concurrency_guard.runner.route_inspector import _extract_mutated_attribute


def test_route_inspector_extracts_attribute_from_collection_mutator_call() -> None:
    source = """
async def tag_wallet(wallet):
    wallet.tags.append("verified")
"""
    fn = ast.parse(source).body[0]
    assert isinstance(fn, ast.AsyncFunctionDef)
    assert _extract_mutated_attribute(fn) == "tags"
