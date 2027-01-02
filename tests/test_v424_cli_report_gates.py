"""End-to-end tests for CLI HTML report output and --min-score CI gate."""

from __future__ import annotations

from pathlib import Path

from typer.testing import CliRunner

from concurrency_guard.cli import app


def test_cli_report_html_and_min_score_gate(tmp_path: Path) -> None:
    vuln_dir = tmp_path / "vuln"
    clean_dir = tmp_path / "clean"
    vuln_dir.mkdir()
    clean_dir.mkdir()
    (vuln_dir / "bad.py").write_text("import time\nasync def s():\n    time.sleep(0.1)\n", encoding="utf-8")
    (clean_dir / "ok.py").write_text("async def ok():\n    return 1\n", encoding="utf-8")

    html_out = tmp_path / "audit.html"
    res_fail = CliRunner().invoke(
        app, ["report", str(vuln_dir), "--format", "html", "--output", str(html_out), "--min-score", "95"]
    )
    res_pass = CliRunner().invoke(
        app, ["report", str(clean_dir), "--format", "markdown", "--min-score", "95"]
    )
    assert res_fail.exit_code == 1
    assert html_out.is_file()
    assert "CG-025" in html_out.read_text(encoding="utf-8")
    assert res_pass.exit_code == 0
    assert "100 / 100" in res_pass.stdout
