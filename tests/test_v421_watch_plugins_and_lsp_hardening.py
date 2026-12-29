"""Regression tests for watch mode filtering, plugin validation, and LSP URIs."""
from __future__ import annotations

from pathlib import Path

import pytest

from concurrency_guard.config import CGuardConfig
from concurrency_guard.lsp import finding_to_diagnostic
from concurrency_guard.plugins import PluginError, load_plugins
from concurrency_guard.scanner.ast_rules import ASTFinding, EvidenceStep
from concurrency_guard.watch import watch_project


def test_watch_project_respects_config_ignore_rules(tmp_path: Path) -> None:
    """watch_project filters ignored rules via config.is_rule_enabled."""
    vuln = tmp_path / "app.py"
    vuln.write_text(
        "import asyncio, time\n\n"
        "async def slow():\n"
        "    time.sleep(1)\n",
        encoding="utf-8",
    )
    cfg = CGuardConfig(ignore=["CG-025"])
    results = watch_project(tmp_path, once=True, config=cfg)
    assert len(results) == 1
    assert all(f.rule_id != "CG-025" for f in results[0].findings)


def test_load_plugins_rejects_directories_and_deduplicates_paths(tmp_path: Path) -> None:
    """load_plugins rejects directory.py entries, missing PLUGIN, and duplicates."""
    dir_plugin = tmp_path / "dir.py"
    dir_plugin.mkdir()
    with pytest.raises(PluginError):
        load_plugins(tmp_path, ["dir.py"])

    no_export = tmp_path / "empty_plug.py"
    no_export.write_text("X = 1\n", encoding="utf-8")
    with pytest.raises(PluginError, match="PLUGIN"):
        load_plugins(tmp_path, ["empty_plug.py"])

    valid_plug = tmp_path / "valid_plug.py"
    valid_plug.write_text(
        "class _Plug:\n"
        "    rule_id = 'CUSTOM-001'\n"
        "    severity = 'HIGH'\n"
        "    cwe = 'CWE-362'\n"
        "    def check(self, module):\n"
        "        return []\n"
        "PLUGIN = _Plug()\n",
        encoding="utf-8",
    )
    loaded = load_plugins(tmp_path, ["valid_plug.py", "./valid_plug.py"])
    assert len(loaded) == 1


def test_lsp_finding_to_diagnostic_keeps_buffer_uri_for_memory_evidence() -> None:
    """Evidence steps with '<memory>' or '' reuse the active document URI."""
    finding = ASTFinding(
        rule_id="CG-001",
        filename="untitled:Untitled-1",
        lineno=1,
        function_name="fn",
        message="msg",
        suggested_fix_hint="fix",
        evidence=[EvidenceStep("<memory>", 1, 0, "step")],
    )
    diag = finding_to_diagnostic(finding, ["pass"], uri="untitled:Untitled-1")
    assert diag.related[0]["location"]["uri"] == "untitled:Untitled-1"
