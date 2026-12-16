"""Cross-surface contracts for nested event loop diagnostics."""
import json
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


def test_nested_runner_json(tmp_path: Path) -> None:
    source = tmp_path / "job.py"
    source.write_text(SOURCE)
    result = CliRunner().invoke(app, ["scan", str(source), "--select-rule", "CG-037", "--format", "json", "--no-cache"])
    assert result.exit_code == 1
    finding, = json.loads(result.stdout)["findings"]
    assert (finding["rule_id"], finding["lineno"], finding["function_name"]) == ("CG-037", 3, "job")
    assert [s["line"] for s in finding["evidence"]] == [2, 3]


def test_nested_runner_sarif(tmp_path: Path) -> None:
    source = tmp_path / "job.py"
    source.write_text(SOURCE)
    result = CliRunner().invoke(app, ["scan", str(source), "--format", "sarif", "--no-cache"])
    assert result.exit_code == 1
    item, = json.loads(result.stdout)["runs"][0]["results"]
    assert item["ruleId"] == "CG-037"
    steps = item["codeFlows"][0]["threadFlows"][0]["locations"]
    assert [s["location"]["physicalLocation"]["region"]["startLine"] for s in steps] == [2, 3]
