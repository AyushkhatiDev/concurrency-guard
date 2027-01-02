"""End-to-end tests for CLI fix --check gate before and after patching."""

from __future__ import annotations

from pathlib import Path

from typer.testing import CliRunner

from concurrency_guard.cli import app


def test_cli_fix_check_blocks_unfixed_then_passes_after_fix(tmp_path: Path) -> None:
    target = tmp_path / "sleepy.py"
    target.write_text("import time\nasync def f() -> None:\n    time.sleep(0.2)\n", encoding="utf-8")
    runner = CliRunner()

    check_before = runner.invoke(app, ["fix", str(target), "--check"])
    assert check_before.exit_code == 1

    apply_res = runner.invoke(app, ["fix", str(target), "--write"])
    assert apply_res.exit_code == 0

    check_after = runner.invoke(app, ["fix", str(target), "--check"])
    assert check_after.exit_code == 0
