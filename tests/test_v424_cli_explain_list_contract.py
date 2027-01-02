"""End-to-end tests for cguard explain --list catalog output."""

from __future__ import annotations

from typer.testing import CliRunner

from concurrency_guard.cli import app
from concurrency_guard.sarif import RULE_REGISTRY


def test_cli_explain_list_displays_all_registered_rules() -> None:
    res = CliRunner().invoke(app, ["explain", "--list"])
    assert res.exit_code == 0, res.output
    for rid in RULE_REGISTRY:
        assert rid in res.stdout
