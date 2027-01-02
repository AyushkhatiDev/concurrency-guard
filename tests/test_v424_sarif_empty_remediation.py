"""Regression tests for omitting blank remediation hints in SARIF results."""

from __future__ import annotations

from concurrency_guard.sarif import findings_to_sarif
from concurrency_guard.scanner.ast_rules import ASTFinding


def test_sarif_omits_whitespace_only_remediation_property() -> None:
    finding = ASTFinding(
        rule_id="CG-001",
        filename="app.py",
        lineno=4,
        function_name="withdraw",
        message="Unlocked update",
        suggested_fix_hint="   \n\t ",
    )
    sarif = findings_to_sarif([finding])
    result = sarif["runs"][0]["results"][0]
    assert "properties" not in result
