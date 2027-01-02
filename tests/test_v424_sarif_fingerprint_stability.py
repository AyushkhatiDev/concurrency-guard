"""Stability tests for SARIF primaryLocationLineHash and normalized URIs."""

from __future__ import annotations

from pathlib import Path

from concurrency_guard.sarif import compute_primary_location_hash, findings_to_sarif
from concurrency_guard.scanner.ast_rules import ASTFinding


def test_sarif_primary_location_hash_is_stable_across_calls(tmp_path: Path) -> None:
    f = ASTFinding("CG-001", str(tmp_path / "app" / "pay.py"), 10, "withdraw", "Unlocked", "Use lock")
    s1 = findings_to_sarif([f], workspace_root=tmp_path)
    s2 = findings_to_sarif([f], workspace_root=tmp_path)
    fp1 = s1["runs"][0]["results"][0]["partialFingerprints"]["primaryLocationLineHash"]
    fp2 = s2["runs"][0]["results"][0]["partialFingerprints"]["primaryLocationLineHash"]
    assert fp1 == fp2
    assert fp1 == compute_primary_location_hash("CG-001", "app/pay.py", 10, "Unlocked")
