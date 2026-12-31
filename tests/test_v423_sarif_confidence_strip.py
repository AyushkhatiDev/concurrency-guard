"""Regression tests for SARIF confidence mapping whitespace stripping."""

from __future__ import annotations

from concurrency_guard.sarif import map_confidence_to_level


def test_sarif_map_confidence_to_level_strips_whitespace() -> None:
    assert map_confidence_to_level("  medium ", "CG-001") == "warning"
    assert map_confidence_to_level("\tlow\n", "CG-001") == "note"
    assert map_confidence_to_level(" high ", "CG-001") == "error"
