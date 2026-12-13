"""Consumer contracts for async precision findings."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from typer.testing import CliRunner

from concurrency_guard.cli import app

SOURCE = "async def flush(): pass\nasync def finish():\n    flush()\n"


def scan(path: Path, *options: str, expected: int = 1) -> dict[str, Any]:
    result = CliRunner().invoke(app, ["scan", str(path), "--select-rule", "CG-035", "--format", "json", *options])
    assert result.exit_code == expected, result.output
    payload: dict[str, Any] = json.loads(result.stdout)
    return payload


def test_discarded_json_coordinates(tmp_path: Path) -> None:
    source = tmp_path / "job.py"
    source.write_text(SOURCE)
    finding, = scan(source, "--no-cache")["findings"]
    assert (finding["rule_id"], finding["lineno"], finding["col_offset"], finding["function_name"]) == ("CG-035", 3, 4, "finish")
    assert [step["line"] for step in finding["evidence"]] == [1, 3]


def test_sarif_discarded_flow(tmp_path: Path) -> None:
    source = tmp_path / "job.py"
    source.write_text(SOURCE)
    result = CliRunner().invoke(app, ["scan", str(source), "--no-cache", "--format", "sarif", "--select-rule", "CG-035"])
    assert result.exit_code == 1
    run = json.loads(result.stdout)["runs"][0]
    finding, = run["results"]
    locations = finding["codeFlows"][0]["threadFlows"][0]["locations"]
    assert [loc["location"]["physicalLocation"]["region"]["startLine"] for loc in locations] == [1, 3]
    assert any(rule["id"] == "CG-035" for rule in run["tool"]["driver"]["rules"])


def test_file_cache_parity(tmp_path: Path) -> None:
    source = tmp_path / "job.py"
    source.write_text(SOURCE)
    options = ("--cache-dir", str(tmp_path / "cache"))
    uncached = scan(source, "--no-cache")
    cold = scan(source, *options)
    warm = scan(source, *options)
    assert cold["findings"] == warm["findings"] == uncached["findings"]
    assert cold["cache_misses"] == warm["cache_hits"] == 1


def test_sqlite_invalidation(tmp_path: Path) -> None:
    source = tmp_path / "job.py"
    source.write_text(SOURCE)
    options = ("--cache-path", str(tmp_path / "scan.sqlite"))
    assert scan(source, *options)["findings"] == scan(source, *options)["findings"]
    source.write_text(SOURCE.replace("    flush()", "    await flush()"))
    assert scan(source, *options, expected=0)["findings"] == []


def test_parallel_scan_parity(tmp_path: Path) -> None:
    source = tmp_path / "job.py"
    source.write_text(SOURCE)
    (tmp_path / "other.py").write_text(SOURCE)
    single = scan(tmp_path, "--no-cache", "--jobs", "1")
    parallel = scan(tmp_path, "--no-cache", "--jobs", "2")
    assert single["findings"] == parallel["findings"]
    assert len(single["findings"]) == 2


def test_inline_discard_suppression(tmp_path: Path) -> None:
    source = tmp_path / "job.py"
    source.write_text(SOURCE)
    source.write_text(SOURCE.rstrip() + "  # cguard: ignore[CG-035]\n")
    assert scan(source, "--no-cache", expected=0)["findings"] == []
    source.write_text(SOURCE.rstrip() + "  # cguard: ignore[CG-033]\n")
    assert scan(source, "--no-cache")["findings_count"] == 1


def test_baseline_line_drift(tmp_path: Path) -> None:
    source = tmp_path / "job.py"
    source.write_text(SOURCE)
    baseline = tmp_path / "baseline.json"
    result = CliRunner().invoke(app, ["baseline", "create", str(tmp_path), "-o", str(baseline)])
    assert result.exit_code == 0, result.output
    source.write_text("# shifted\n" + SOURCE)
    payload = scan(tmp_path, "--baseline", str(baseline), "--no-cache", expected=0)
    assert payload["baseline"]["baselined_count"] == 1
    assert not payload["findings"]


def test_strict_outputs_recover(tmp_path: Path) -> None:
    source = tmp_path / "job.py"
    source.write_text(SOURCE)
    source.write_text("async def unfinished(")
    result = CliRunner().invoke(app, ["scan", str(source), "--strict-inputs", "--no-cache"])
    assert result.exit_code == 2
    source.write_text(SOURCE)
    assert scan(source, "--strict-inputs", "--no-cache")["findings_count"] == 1


def test_explain_cli(tmp_path: Path) -> None:
    source = tmp_path / "job.py"
    source.write_text(SOURCE)
    result = CliRunner().invoke(app, ["explain", "cg-035"])
    assert result.exit_code == 0
    assert all(s in result.stdout for s in ("CWE-252", "Unsafe example", "Safe example", "Autofix: manual"))


def test_editor_related_information(tmp_path: Path) -> None:
    source = tmp_path / "job.py"
    source.write_text(SOURCE)
    from concurrency_guard.lsp import diagnostic_to_dict, finding_to_diagnostic
    from concurrency_guard.scanner.ast_rules import scan_source_code

    text = SOURCE.replace("    flush()", '    "🌿"; flush()')
    finding, = [f for f in scan_source_code(text, filename=str(source)) if f.rule_id == "CG-035"]
    diag = diagnostic_to_dict(finding_to_diagnostic(finding, text.splitlines(), source.as_uri()))
    assert diag["range"]["start"] == {"line": 2, "character": 10}
    assert [step["location"]["range"]["start"]["line"] for step in diag["relatedInformation"]] == [0, 2]


def test_manual_editor_action(tmp_path: Path) -> None:
    source = tmp_path / "job.py"
    source.write_text(SOURCE)
    from concurrency_guard.lsp import generate_code_actions

    actions = generate_code_actions(source.as_uri(), SOURCE, [{"code": "CG-035", "range": {"start": {"line": 2}}}], {"start": {"line": 2}})
    assert actions == []


def test_fixer_explains_manual_discarded_call() -> None:
    from concurrency_guard.patcher.cst_fixer import apply_all_fixes_with_report

    result = apply_all_fixes_with_report(SOURCE, rules={"CG-035"})
    skip, = result.skipped
    assert (skip.rule_id, skip.lineno) == ("CG-035", 3)
    assert not result.modified
    assert result.code == SOURCE


def test_fix_write_is_manual(tmp_path: Path) -> None:
    source = tmp_path / "job.py"
    source.write_text(SOURCE)
    result = CliRunner().invoke(app, ["fix", str(source), "-r", "CG-035", "--write", "--format", "json"])
    assert result.exit_code == 0, result.output
    assert source.read_text() == SOURCE
    assert not json.loads(result.stdout)["files"][0]["fixed_rules"]


def test_simulation_default_scope(tmp_path: Path) -> None:
    source = tmp_path / "job.py"
    source.write_text(SOURCE)
    result = CliRunner().invoke(app, ["simulate", str(source), "--format", "json"])
    assert result.exit_code == 0, result.output
    assert "No race conditions found to simulate" in result.output or json.loads(result.stdout)["simulated_findings"] == 0


def test_diff_and_full_parity(tmp_path: Path) -> None:
    source = tmp_path / "job.py"
    source.write_text(SOURCE)
    import subprocess

    def git(*args: str) -> None:
        subprocess.run(["git", "-C", str(tmp_path), *args], check=True, capture_output=True)

    git("init")
    git("config", "user.name", "Test")
    git("config", "user.email", "test@example.invalid")
    source.write_text("async def flush(): pass\n")
    (tmp_path / "unchanged.py").write_text(SOURCE)
    git("add", ".")
    git("commit", "-m", "base")
    source.write_text(SOURCE)
    git("add", "job.py")
    git("commit", "-m", "discard")
    full = scan(tmp_path, "--no-cache")
    diff = scan(tmp_path, "--no-cache", "--diff-base", "HEAD~1")
    assert diff["scanned_files"] == 1
    assert diff["findings"] == [f for f in full["findings"] if Path(f["filename"]).name == "job.py"]


def test_default_fix_explains_discarded_calls(tmp_path: Path) -> None:
    path = tmp_path / "job.py"
    path.write_text(SOURCE)
    result = CliRunner().invoke(app, ["fix", str(path), "--dry-run", "--format", "json"])
    assert result.exit_code == 0
    assert "Choose whether to await" in result.stdout
    assert path.read_text() == SOURCE
