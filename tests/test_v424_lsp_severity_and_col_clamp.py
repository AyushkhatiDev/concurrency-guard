"""Regression tests for LSP severity trimming and negative col_offset clamping."""

from __future__ import annotations

from concurrency_guard.lsp import finding_to_diagnostic
from concurrency_guard.scanner.ast_rules import ASTFinding


def test_lsp_finding_to_diagnostic_trims_confidence_and_clamps_col() -> None:
    finding = ASTFinding(
        rule_id="CG-025",
        filename="svc.py",
        lineno=1,
        function_name="run",
        message="Blocking sleep",
        suggested_fix_hint="Use asyncio.sleep",
        confidence="  medium ",
        col_offset=-4,
    )
    diag = finding_to_diagnostic(finding, ["time.sleep(1)"], "file:///svc.py")
    assert diag.severity == 2
    assert diag.range.start.character == 0
