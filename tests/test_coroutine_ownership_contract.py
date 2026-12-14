"""Release contracts for coroutine reuse diagnostics."""
import json
from pathlib import Path
from typing import Any

from typer.testing import CliRunner

from concurrency_guard.cli import app

SOURCE = "async def work(): pass\nasync def job():\n    c = work()\n    await c\n    await c\n"


def scan(path: Path, *options: str, expected: int = 1) -> dict[str, Any]:
    result = CliRunner().invoke(app, ["scan", str(path), "--format", "json", "--select-rule", "CG-036", *options])
    assert result.exit_code == expected, result.output
    payload: dict[str, Any] = json.loads(result.stdout)
    return payload


def test_ordered_json_evidence(tmp_path: Path) -> None:
    file = tmp_path / "job.py"
    file.write_text(SOURCE)
    finding, = scan(file, "--no-cache")["findings"]
    assert (finding["rule_id"], finding["function_name"], finding["lineno"]) == ("CG-036", "job", 5)
    assert [(step["message"], step["line"]) for step in finding["evidence"]] == [
        ("Coroutine creation", 3), ("First consumption", 4), ("Coroutine reuse", 5),
    ]


def test_sarif_flow(tmp_path: Path) -> None:
    file = tmp_path / "job.py"
    file.write_text(SOURCE)
    result = CliRunner().invoke(app, ["scan", str(file), "--format", "sarif", "--no-cache"])
    assert result.exit_code == 1
    run = json.loads(result.stdout)["runs"][0]
    finding, = [item for item in run["results"] if item["ruleId"] == "CG-036"]
    locations = finding["codeFlows"][0]["threadFlows"][0]["locations"]
    assert [loc["location"]["physicalLocation"]["region"]["startLine"] for loc in locations] == [3, 4, 5]


def test_manual_fix(tmp_path: Path) -> None:
    file = tmp_path / "job.py"
    file.write_text(SOURCE)
    result = CliRunner().invoke(app, ["fix", str(file), "--write", "--rule", "CG-036", "--format", "json"])
    assert result.exit_code == 0
    assert "sharing one task result" in result.stdout
    assert file.read_text() == SOURCE


def test_incremental_parity(tmp_path: Path) -> None:
    file = tmp_path / "job.py"
    file.write_text(SOURCE)
    cold = scan(file, "--cache-dir", str(tmp_path / "cache"))
    warm = scan(file, "--cache-dir", str(tmp_path / "cache"))
    assert warm["cache_hits"] == 1
    assert cold["findings"] == warm["findings"] == scan(file, "--no-cache")["findings"]


def test_worker_parity(tmp_path: Path) -> None:
    file = tmp_path / "job.py"
    file.write_text(SOURCE)
    (tmp_path / "other.py").write_text(SOURCE)
    assert scan(tmp_path, "--no-cache", "--jobs", "1")["findings"] == scan(tmp_path, "--no-cache", "--jobs", "2")["findings"]


def test_pragma(tmp_path: Path) -> None:
    file = tmp_path / "job.py"
    file.write_text(SOURCE)
    file.write_text(SOURCE.rstrip() + "  # cguard: ignore[CG-036]\n")
    assert not scan(file, "--no-cache", expected=0)["findings"]


def test_baseline(tmp_path: Path) -> None:
    file = tmp_path / "job.py"
    file.write_text(SOURCE)
    baseline = tmp_path / "base.json"
    result = CliRunner().invoke(app, ["baseline", "create", str(file), "-o", str(baseline)])
    assert result.exit_code == 0, result.output
    file.write_text("# header\n" + SOURCE)
    assert scan(file, "--baseline", str(baseline), "--no-cache", expected=0)["baseline"]["baselined_count"] == 1


def test_diff_scope(tmp_path: Path) -> None:
    file = tmp_path / "job.py"
    file.write_text(SOURCE)
    import subprocess

    def git(*args: str) -> None:
        subprocess.run(["git", "-C", str(tmp_path), *args], capture_output=True, check=True)

    git("init")
    git("config", "user.name", "Test")
    git("config", "user.email", "test@example.invalid")
    file.write_text("pass")
    (tmp_path / "untouched.py").write_text(SOURCE)
    git("add", ".")
    git("commit", "-m", "base")
    file.write_text(SOURCE)
    git("add", "job.py")
    git("commit", "-m", "change")
    full = scan(tmp_path, "--no-cache")["findings"]
    assert scan(tmp_path, "--no-cache", "--diff-base", "HEAD~1")["findings"] == [f for f in full if Path(f["filename"]) == file]


def test_editor(tmp_path: Path) -> None:
    file = tmp_path / "job.py"
    file.write_text(SOURCE)
    from concurrency_guard.lsp import diagnostic_to_dict, finding_to_diagnostic
    from concurrency_guard.scanner.ast_rules import scan_source_code

    finding, = [f for f in scan_source_code(SOURCE, filename=str(file)) if f.rule_id == "CG-036"]
    diagnostic = diagnostic_to_dict(finding_to_diagnostic(finding, SOURCE.splitlines(), file.as_uri()))
    assert [r["location"]["range"]["start"]["line"] for r in diagnostic["relatedInformation"]] == [2, 3, 4]
