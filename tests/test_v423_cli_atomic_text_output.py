"""Regression tests for atomic plain-text CLI scan --output writes."""

from __future__ import annotations

from pathlib import Path

from typer.testing import CliRunner

from concurrency_guard.cli import app


def test_cli_scan_text_output_writes_atomically(tmp_path: Path) -> None:
    src = tmp_path / "app.py"
    src.write_text(
        "import time\nasync def slow() -> None:\n    time.sleep(0.1)\n",
        encoding="utf-8",
    )
    out = tmp_path / "reports" / "findings.txt"
    res = CliRunner().invoke(app, ["scan", str(src), "--no-cache", "--output", str(out)])
    assert res.exit_code == 1
    assert out.is_file()
    assert "CG-025" in out.read_text(encoding="utf-8")
    assert [p for p in out.parent.iterdir() if p.name != "findings.txt"] == []
