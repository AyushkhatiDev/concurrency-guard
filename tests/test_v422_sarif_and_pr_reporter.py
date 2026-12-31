"""Regression tests for SARIF plugin CWE stripping and PR Markdown CRLF/encoding handling."""

from __future__ import annotations

from pathlib import Path

from concurrency_guard.reporter.github_pr import generate_github_pr_markdown
from concurrency_guard.sarif import findings_to_sarif
from concurrency_guard.scanner.ast_rules import ASTFinding


def test_sarif_strips_whitespace_from_plugin_cwe_tags() -> None:
    finding = ASTFinding(
        rule_id="ACME-001",
        filename="app.py",
        lineno=1,
        function_name="run",
        message="Example race",
        suggested_fix_hint="Lock state",
        confidence="MEDIUM",
        cwe="  CWE-833 ",
    )
    sarif = findings_to_sarif([finding])
    rule = next(r for r in sarif["runs"][0]["tool"]["driver"]["rules"] if r["id"] == "ACME-001")
    assert rule["properties"]["tags"] == ["concurrency", "CWE-833"]


def test_github_pr_markdown_handles_non_utf8_and_crlf_equivalence(tmp_path: Path) -> None:
    target = tmp_path / "legacy.py"
    target.write_bytes(b"def f():\r\n    # latin1: \xff\r\n    return 1\r\n")
    md = generate_github_pr_markdown(
        target,
        [],
        patched_code="def f():\n    # latin1: \ufffd\n    return 1\n",
    )
    assert "Deterministic LibCST Auto-Patch Diff" not in md
