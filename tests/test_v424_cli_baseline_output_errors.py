"""Regression tests for baseline CLI --output error handling."""

from __future__ import annotations

import re
from pathlib import Path

from typer.testing import CliRunner

from concurrency_guard.cli import app


def test_cli_baseline_reports_clean_error_when_output_is_directory(tmp_path: Path) -> None:
    src = tmp_path / "app.py"
    src.write_text("x = 1\n", encoding="utf-8")
    out_dir = tmp_path / "dir_target"
    out_dir.mkdir()

    res = CliRunner().invoke(app, ["baseline", "create", str(src), "--output", str(out_dir)])
    assert res.exit_code == 2
    plain = re.sub(r"\x1b\[[0-9;]*m", "", res.output)
    assert "--output" in plain
