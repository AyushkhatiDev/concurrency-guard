import json
from pathlib import Path

from typer.testing import CliRunner

from concurrency_guard.cli import app


def test_comma_separated_rule_selection(tmp_path: Path) -> None:
    source = tmp_path / "tasks.py"
    source.write_text("async def run():\n    async with AsyncSession() as db:\n        asyncio.create_task(work(db))\n")
    result = CliRunner().invoke(app, ["scan", str(source), "--no-cache", "--select-rule", "CG-031,CG-034", "--format", "json"])
    assert result.exit_code == 1, result.output
    assert [f["rule_id"] for f in json.loads(result.stdout)["findings"]] == ["CG-034"]


def test_explain_accepts_lowercase_rule_ids() -> None:
    result = CliRunner().invoke(app, ["explain", "cg-034"])
    assert result.exit_code == 0, result.output
    assert "CWE-664" in result.stdout
    assert "Autofix: manual" in result.stdout
