"""Regression coverage for scan configuration, editor edits, and async joins."""
import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from concurrency_guard.cli import app
from concurrency_guard.lsp import DocumentStore, finding_to_diagnostic, generate_code_actions
from concurrency_guard.scanner.ast_rules import ASTFinding, scan_source_code


def test_scan_uses_settings_relative_to_config(tmp_path: Path) -> None:
    root = tmp_path / "src"
    root.mkdir()
    (root / "app.py").write_text("value = 1\n")
    (tmp_path / ".cguard.toml").write_text('jobs = 1\nrules_file = "rules.yml"\n')
    (tmp_path / "rules.yml").write_text("rules: []\n")
    args = ["scan", str(root), "--no-cache", "--format", "json"]
    runner = CliRunner()
    result = runner.invoke(app, args)
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["workers"] == 1
    override = runner.invoke(app, [*args, "--jobs", "2"])
    assert override.exit_code == 0, override.output
    assert json.loads(override.stdout)["workers"] == 2


def test_scan_cross_file_config_and_override(tmp_path: Path) -> None:
    (tmp_path / ".cguard.toml").write_text("cross_file = false\n")
    (tmp_path / "helper.py").write_text("lock = asyncio.Lock()\nasync def take():\n    async with lock: pass\n")
    (tmp_path / "app.py").write_text(
        "from helper import lock, take\nasync def run():\n    async with lock: await take()\n"
    )
    args = ["scan", str(tmp_path), "--no-cache", "--select-rule", "CG-032", "--format", "json"]
    runner = CliRunner()
    local = runner.invoke(app, args)
    assert local.exit_code == 0, local.output
    cross_file = runner.invoke(app, [*args, "--cross-file"])
    assert cross_file.exit_code == 1, cross_file.output
    assert [f["rule_id"] for f in json.loads(cross_file.stdout)["findings"]] == ["CG-032"]


@pytest.mark.parametrize(("payload", "message"), [
    ("rules: [", "Invalid rule YAML"),
    ("rule: []", "Rule YAML must be a list"),
])
def test_invalid_rule_yaml_exits_as_usage_error(tmp_path: Path, payload: str, message: str) -> None:
    rules = tmp_path / "rules.yml"
    rules.write_text(payload)
    result = CliRunner().invoke(app, ["scan", str(tmp_path), "--no-cache", "--rules", str(rules)])
    assert result.exit_code == 2, result.output
    assert message in result.output


@pytest.mark.parametrize("payload", ["[]", '{"findings": {}}', '{"findings": [{}]}', "{"])
def test_invalid_baselines_exit_as_usage_errors(tmp_path: Path, payload: str) -> None:
    baseline = tmp_path / "baseline.json"
    baseline.write_text(payload)
    result = CliRunner().invoke(app, ["scan", str(tmp_path), "--no-cache", "--baseline", str(baseline)])
    assert result.exit_code == 2, result.output
    assert "Invalid baseline" in result.output


@pytest.mark.parametrize("flag", ["--update-baseline", "--fail-on-stale-baseline"])
def test_baseline_only_options_need_a_baseline(tmp_path: Path, flag: str) -> None:
    result = CliRunner().invoke(app, ["scan", str(tmp_path), "--no-cache", flag])
    assert result.exit_code == 2, result.output
    assert "requires a baseline path" in result.output


def test_invalid_output_format_does_not_create_a_report(tmp_path: Path) -> None:
    output = tmp_path / "report.json"
    result = CliRunner().invoke(app, ["scan", str(tmp_path), "--format", "yaml", "--output", str(output)])
    assert result.exit_code == 2, result.output
    assert "format must be one of" in result.output
    assert not output.exists()


@pytest.mark.parametrize(("ending", "position"), [
    ("\n", {"line": 4, "character": 0}),
    ("", {"line": 3, "character": 19}),
])
def test_quick_fix_replaces_the_complete_document(ending: str, position: dict[str, int]) -> None:
    uri = "file:///tmp/app.py"
    source = 'async def run():\n    try: await work()\n    except: pass\n# trailing emoji 😀' + ending
    selection = {"start": {"line": 2}, "end": {"line": 2}}
    diagnostic = {"code": "CG-033", "range": selection}
    action, = generate_code_actions(uri, source, [diagnostic], selection)
    edit, = action["edit"]["changes"][uri]
    assert edit["range"]["end"] == position


def test_editor_preserves_versions_across_saves_and_rejects_older_changes() -> None:
    store = DocumentStore()
    uri = "file:///tmp/app.py"
    store.open(uri, "opened", version=3)
    assert store.update(uri, "old", version=2) is None
    saved = store.update(uri, "saved")
    assert saved is not None
    assert saved.version == 3
    assert saved.content == "saved"


def test_low_confidence_maps_to_editor_information() -> None:
    finding = ASTFinding("CG-034", "app.py", 1, "run", "example", "", confidence="LOW")
    assert finding_to_diagnostic(finding).severity == 3


@pytest.mark.parametrize(("body", "expected"), [
    ("alias = group\nalias.create_task(work(db))", True),
    ("alias = group\nalias = other\nalias.create_task(work(db))", False),
    ("await asyncio.gather(asyncio.create_task(work(db)))", False),
    ("await asyncio.gather(asyncio.create_task(work(db)), other())", True),
])
def test_session_lifetime_with_aliases_and_inline_joins(body: str, expected: bool) -> None:
    source = ("async def run():\n    async with asyncio.TaskGroup() as group:\n"
              "        async with AsyncSession() as db:\n"
              + "\n".join("            " + line for line in body.splitlines()))
    assert any(f.rule_id == "CG-034" for f in scan_source_code(source)) is expected
