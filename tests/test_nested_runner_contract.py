"""Cross-surface contracts for nested event loop diagnostics."""
from pathlib import Path

from typer.testing import CliRunner

from concurrency_guard.cli import app

SOURCE = "import asyncio\nasync def job():\n    return asyncio.run(work())\n"


def test_nested_runner_fix_is_manual(tmp_path: Path) -> None:
    source = tmp_path / "job.py"
    source.write_text(SOURCE)
    result = CliRunner().invoke(app, ["fix", str(source), "--write", "--format", "json"])
    assert result.exit_code == 0
    assert "Review loop ownership" in result.stdout
    assert source.read_text() == SOURCE
