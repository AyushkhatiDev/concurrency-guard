"""Regression tests for CLI flags, explain summaries, PR report suppression, and cguard parity."""
from __future__ import annotations

import importlib
from pathlib import Path

from typer.testing import CliRunner

from concurrency_guard import __version__
from concurrency_guard.cli import app
from concurrency_guard.explain import format_rule_summary


def test_cli_version_short_flag_and_explain_summary() -> None:
    """cguard -V prints version and format_rule_summary lists built-in rules."""
    runner = CliRunner()
    res = runner.invoke(app, ["-V"])
    assert res.exit_code == 0
    assert __version__ in res.stdout

    summary = format_rule_summary()
    assert "CG-001" in summary
    assert "CG-042" in summary

    cguard_explain = importlib.import_module("cguard.explain")
    assert cguard_explain.format_rule_summary() == summary


def test_cli_simulate_export_test_refuses_to_overwrite_scanned_file(tmp_path: Path) -> None:
    """cguard simulate --export-test fails with BadParameter if targeting a scanned source file."""
    vuln = tmp_path / "wallet.py"
    vuln.write_text("x = 1\n", encoding="utf-8")

    runner = CliRunner()
    res = runner.invoke(app, ["simulate", str(vuln), "--export-test", str(vuln)])
    assert res.exit_code != 0


def test_cli_pr_report_markdown_honors_inline_suppressions(tmp_path: Path) -> None:
    """cguard report writing pr_report.md honors # cg:ignore pragmas."""
    vuln = tmp_path / "suppressed.py"
    vuln.write_text(
        "import time\n\n"
        "async def slow():\n"
        "    time.sleep(1)  # cg:ignore[CG-025]\n",
        encoding="utf-8",
    )
    out = tmp_path / "pr_report.md"
    runner = CliRunner()
    res = runner.invoke(app, ["report", str(vuln), "--output", str(out)])
    assert res.exit_code == 0
    assert "Verification Passed" in out.read_text(encoding="utf-8")


def test_cguard_diff_scope_and_plugins_mirrors() -> None:
    """cguard.diff_scope and cguard.plugins expose expected public symbols."""
    diff_scope_mod = importlib.import_module("cguard.diff_scope")
    plugins_mod = importlib.import_module("cguard.plugins")
    assert callable(diff_scope_mod.changed_python_paths)
    assert callable(plugins_mod.load_plugins)
