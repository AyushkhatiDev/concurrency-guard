"""Regression tests for SuppressionFilter clear() and non-positive line numbers."""

from __future__ import annotations

from pathlib import Path

from concurrency_guard.scanner.suppression import SuppressionFilter


def test_suppression_filter_clear_and_non_positive_lines(tmp_path: Path) -> None:
    target = tmp_path / "svc.py"
    source = "x = 1  # cg:ignore[CG-001]\n"
    filt = SuppressionFilter()
    filt.parse_source(source, filepath=target)

    assert filt.should_suppress("CG-001", target, 0) is False
    assert filt.should_suppress("CG-001", target, -5) is False
    assert filt.should_suppress("CG-001", target, 1) is True

    filt.clear()
    target.unlink(missing_ok=True)
    assert filt.suppressed_count == 0
    assert filt.should_suppress("CG-001", target, 1) is False
