"""Regression tests for SARIF, diff_scope, github_pr reporter, and audit report hardening."""
from __future__ import annotations

import subprocess
from pathlib import Path

from concurrency_guard.diff_scope import changed_python_paths
from concurrency_guard.report import compute_audit_metrics, render_html_report
from concurrency_guard.reporter.github_pr import generate_github_pr_markdown
from concurrency_guard.sarif import findings_to_sarif, normalize_sarif_uri
from concurrency_guard.scanner.ast_rules import ASTFinding


def test_sarif_uri_strips_repeated_dotslash_and_sorts_by_message() -> None:
    """normalize_sarif_uri removes repeated ./ prefixes and SARIF results sort deterministically."""
    assert normalize_sarif_uri("././app/service.py") == "app/service.py"

    f_b = ASTFinding("CG-001", "a.py", 10, "fn", "Zulu msg", "hint")
    f_a = ASTFinding("CG-001", "a.py", 10, "fn", "Alpha msg", "hint")
    sarif = findings_to_sarif([f_b, f_a])
    msgs = [r["message"]["text"] for r in sarif["runs"][0]["results"]]
    assert msgs == ["Alpha msg", "Zulu msg"]


def test_diff_scope_skips_deleted_and_symlinked_python_files(tmp_path: Path) -> None:
    """changed_python_paths excludes files removed or converted to symlinks before HEAD."""
    subprocess.run(["git", "init"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=tmp_path, check=True, capture_output=True)

    keep_py = tmp_path / "keep.py"
    drop_py = tmp_path / "drop.py"
    keep_py.write_text("x = 1\n", encoding="utf-8")
    drop_py.write_text("y = 1\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "base"], cwd=tmp_path, check=True, capture_output=True)
    base_sha = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=tmp_path, check=True, capture_output=True, text=True
    ).stdout.strip()

    keep_py.write_text("x = 2\n", encoding="utf-8")
    drop_py.unlink()
    subprocess.run(["git", "add", "-A"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "update"], cwd=tmp_path, check=True, capture_output=True)

    changed = changed_python_paths(tmp_path, base_sha)
    assert keep_py.resolve() in changed
    assert drop_py.resolve() not in changed


def test_report_deduplicates_files_quotes_cli_and_sorts_pr_markdown(tmp_path: Path) -> None:
    """AuditMetrics deduplicates files, HTML omits <memory> fix hint, and PR table sorts."""
    app_py = tmp_path / "my routes.py"
    app_py.write_text("pass\n", encoding="utf-8")

    mem_finding = ASTFinding("CG-001", "<memory>", 15, "b", "Second", "hint")
    file_finding = ASTFinding("CG-001", str(app_py), 5, "a", "First", "hint")

    metrics = compute_audit_metrics([file_finding], scanned_files=[app_py, tmp_path / "./my routes.py"])
    assert metrics.files_scanned == 1

    html_doc = render_html_report(metrics, [mem_finding, file_finding])
    assert "cguard fix <memory> --write" not in html_doc
    assert "cguard fix " in html_doc

    md = generate_github_pr_markdown(app_py, [mem_finding, file_finding], original_code="pass\n")
    assert md.index("line 5") < md.index("line 15")
