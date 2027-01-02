"""Regression tests for multiset fingerprint accounting in baseline ratcheting."""

from __future__ import annotations

from concurrency_guard.baseline import create_baseline, filter_with_baseline
from concurrency_guard.scanner.ast_rules import ASTFinding


def test_baseline_multiset_tracks_duplicate_identical_fingerprints() -> None:
    f1 = ASTFinding("CG-025", "a.py", 1, "fn", "Blocked", "Use asyncio.sleep")
    f2 = ASTFinding("CG-025", "a.py", 2, "fn", "Blocked", "Use asyncio.sleep")
    f3 = ASTFinding("CG-025", "a.py", 3, "fn", "Blocked", "Use asyncio.sleep")

    baseline = create_baseline([f1])
    res = filter_with_baseline([f1, f2, f3], baseline)
    assert len(res.baselined_findings) == 1
    assert len(res.new_findings) == 2
