"""Regression tests for concurrency_guard.scanner package exports."""

from __future__ import annotations

import concurrency_guard.scanner as scanner_pkg


def test_scanner_package_exposes_evidence_yaml_and_sort_helpers() -> None:
    assert "EvidenceStep" in scanner_pkg.__all__
    assert "load_yaml_rules" in scanner_pkg.__all__
    assert "sort_findings" in scanner_pkg.__all__
    assert callable(scanner_pkg.load_yaml_rules)
    assert callable(scanner_pkg.sort_findings)
