"""End-to-end tests for CLI scan JSON and SARIF output determinism."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from concurrency_guard.cli import app


def test_cli_scan_json_and_sarif_outputs_are_deterministic(tmp_path: Path) -> None:
    target = tmp_path / "svc.py"
    target.write_text("import time\nasync def slow():\n    time.sleep(0.1)\n", encoding="utf-8")
    runner = CliRunner()
    res_json = runner.invoke(app, ["scan", str(target), "--no-cache", "--format", "json"])
    res_sarif = runner.invoke(app, ["scan", str(target), "--no-cache", "--format", "sarif"])

    assert res_json.exit_code == 1
    assert res_sarif.exit_code == 1
    parsed_json = json.loads(res_json.stdout)
    parsed_sarif = json.loads(res_sarif.stdout)
    assert parsed_json["findings"][0]["rule_id"] == "CG-025"
    assert parsed_sarif["version"] == "2.1.0"
    assert parsed_sarif["runs"][0]["results"][0]["ruleId"] == "CG-025"
