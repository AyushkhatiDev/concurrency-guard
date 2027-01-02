"""Regression contract test for examples/vulnerable_wallet.py."""

from __future__ import annotations

from pathlib import Path

from concurrency_guard.scanner.ast_rules import scan_file


def test_vulnerable_wallet_example_flags_withdraw_only() -> None:
    wallet = Path(__file__).resolve().parent.parent / "examples" / "vulnerable_wallet.py"
    findings = scan_file(wallet)
    funcs = {(f.rule_id, f.function_name) for f in findings}
    assert ("CG-001", "withdraw") in funcs
    assert ("CG-002", "withdraw") in funcs
    assert all(f.function_name != "withdraw_safe" for f in findings)
