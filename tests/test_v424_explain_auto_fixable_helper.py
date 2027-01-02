"""Regression tests for list_auto_fixable_rules metadata helper."""

from __future__ import annotations

from concurrency_guard.explain import list_auto_fixable_rules
from concurrency_guard.report import AUTO_FIXABLE_RULES


def test_list_auto_fixable_rules_matches_sorted_registry() -> None:
    rules = list_auto_fixable_rules()
    assert rules == sorted(AUTO_FIXABLE_RULES)
    assert "CG-001" in rules
    assert "CG-022" in rules
    assert "CG-025" in rules
