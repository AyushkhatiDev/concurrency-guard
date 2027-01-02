"""Regression tests for delimiter escaping and line clamping in generate_github_pr_markdown."""

from __future__ import annotations

from pathlib import Path

from concurrency_guard.reporter.github_pr import generate_github_pr_markdown
from concurrency_guard.scanner.ast_rules import ASTFinding


def test_github_pr_markdown_escapes_delimiters_and_clamps_line(tmp_path: Path) -> None:
    finding = ASTFinding(
        rule_id="ACME|01",
        filename="app.py",
        lineno=-2,
        function_name="fn|a",
        message="bad | state",
        suggested_fix_hint="fix | hint",
    )
    md = generate_github_pr_markdown(tmp_path / "app.py", [finding], original_code="x = 1\n")
    assert "`ACME\\|01`" in md
    assert "`fn\\|a`" in md
    assert "`line 1`" in md
