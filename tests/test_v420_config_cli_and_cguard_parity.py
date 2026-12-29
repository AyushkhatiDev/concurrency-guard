"""Regression tests for v4.20.0 config, baseline, report, explain, LSP, and cguard parity."""
from __future__ import annotations

import importlib
from pathlib import Path

from typer.testing import CliRunner

from concurrency_guard.baseline import normalize_relative_path
from concurrency_guard.cli import app
from concurrency_guard.config import load_cguard_config
from concurrency_guard.explain import EXAMPLES, IMPACT, explain_rule, list_supported_rules
from concurrency_guard.lsp import generate_code_actions
from concurrency_guard.report import CWE_DESCRIPTIONS, get_cwe_for_finding
from concurrency_guard.sarif import RULE_REGISTRY
from concurrency_guard.scanner.ast_rules import ASTFinding


def test_cguard_package_mirrors_new_modules_cleanly() -> None:
    """All core analysis modules have working cguard.* mirror imports."""
    expected = {
        "cguard.async_rules": "shared_sessions",
        "cguard.cfg": "build_function_cfg",
        "cguard.explain": "explain_rule",
        "cguard.scenarios": "load_examples",
        "cguard.shared_state": "shared_writes",
    }
    for mod_name, symbol in expected.items():
        module = importlib.import_module(mod_name)
        assert hasattr(module, symbol)


def test_config_deduplicates_custom_lock_names_and_per_file_ignores(tmp_path: Path) -> None:
    """load_config deduplicates lock names and per-file rule IDs while preserving order."""
    pyproject = tmp_path / "pyproject.toml"
    pyproject.write_text(
        "[tool.cguard]\n"
        'custom_lock_names = ["my_lock", "other_lock", "my_lock"]\n'
        "[tool.cguard.per_file_ignores]\n"
        '"tests/*" = ["cg-001", "CG-001", "cg-002"]\n',
        encoding="utf-8",
    )
    cfg = load_cguard_config(start_path=tmp_path)
    assert cfg.custom_lock_names == ["my_lock", "other_lock"]
    assert cfg.per_file_ignores["tests/*"] == ["CG-001", "CG-002"]


def test_baseline_normalizes_relative_paths_and_dot_slashes(tmp_path: Path) -> None:
    """normalize_relative_path resolves relative paths against root_dir consistently."""
    app_dir = tmp_path / "app"
    app_dir.mkdir()
    target = app_dir / "routes.py"
    target.write_text("pass\n", encoding="utf-8")

    assert normalize_relative_path("app/routes.py", root_dir=tmp_path) == "app/routes.py"
    assert normalize_relative_path("././missing/mod.py", root_dir=tmp_path) == "missing/mod.py"


def test_lsp_generate_code_actions_ignores_null_ranges() -> None:
    """Null start/end or range fields never raise AttributeError."""
    actions = generate_code_actions(
        uri="file:///app.py",
        source_code="async def f():\n    pass\n",
        diagnostics=[{"code": "CG-001", "source": "ConcurrencyGuard", "range": None}],
        request_range={"start": None, "end": None},
    )
    assert actions == []


def test_explain_sarif_and_report_cwe_registry_consistency() -> None:
    """RULE_REGISTRY, explain.EXAMPLES, report.CWE_DESCRIPTIONS, and CLI --list stay synced."""
    rules = list_supported_rules()
    assert set(rules) == set(RULE_REGISTRY)
    assert set(rules) <= set(EXAMPLES)
    assert "CWE-667" in CWE_DESCRIPTIONS
    assert "CG-001" in explain_rule(" cg-001 ")

    finding = ASTFinding(
        rule_id="CG-001",
        filename="a.py",
        lineno=1,
        function_name="f",
        message="m",
        suggested_fix_hint="h",
        cwe=" cwe-362 ",
    )
    assert get_cwe_for_finding(finding) == ["CWE-362"]
    assert IMPACT["CG-033"]

    runner = CliRunner()
    res = runner.invoke(app, ["explain", "--list"])
    assert res.exit_code == 0
    assert "CG-001" in res.stdout
    assert "CG-042" in res.stdout
