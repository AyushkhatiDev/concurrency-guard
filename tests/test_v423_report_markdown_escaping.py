"""Regression tests for Markdown table escaping in executive reports."""

from __future__ import annotations

from concurrency_guard.report import compute_audit_metrics, render_markdown_report
from concurrency_guard.scanner.ast_rules import ASTFinding


def test_render_markdown_report_escapes_pipes_and_newlines() -> None:
    finding = ASTFinding(
        rule_id="CG-001",
        filename="app|routes.py",
        lineno=12,
        function_name="pay|user",
        message="Unlocked | state\non next line",
        suggested_fix_hint="Use lock | tx",
    )
    metrics = compute_audit_metrics([finding], scanned_files=["app|routes.py"])
    md = render_markdown_report(metrics, [finding])
    assert "\\|" in md
    assert "Unlocked \\| state on next line" in md
