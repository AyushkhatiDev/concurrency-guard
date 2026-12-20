"""Dispatch mode integration and output compatibility."""
import json
import subprocess
from pathlib import Path

import pytest
from typer.testing import CliRunner

from concurrency_guard.cli import app
from concurrency_guard.config import CGuardConfig
from concurrency_guard.lsp import diagnostic_to_dict, finding_to_diagnostic
from concurrency_guard.scanner.ast_rules import scan_source_code

MIXED = 'import asyncio\nasync def run(key):\n    {"go": asyncio.run, "stay": safe}[key](work())\n'


@pytest.mark.parametrize(("selector","section","name"), [
    ("key", "parameters", "key"),
    ('os.getenv("MODE")', "environment", "MODE"),
    ('os.environ["MODE"]', "environment", "MODE"),
    ('os.environ.get("MODE")', "environment", "MODE"),
    ('request["action"]', "request", "action"),
    ('request.get("action")', "request", "action"),
    ('request.query.action', "request", "query.action"),
    ('config.worker.mode', "config", "worker.mode"),
    ('settings["mode"]', "config", "mode"),
    ('args.mode', "cli", "mode"),
    ('cli.mode', "cli", "mode"),
    ("key", "locals", "key"),
])
def test_inputs(tmp_path: Path, selector: str, section: str, name: str) -> None:
    source = tmp_path / "app.py"
    source.write_text(f"import asyncio, os\nasync def run(key):\n    getattr(asyncio, {selector})(work())\n")
    profile = tmp_path / "examples.json"
    values = ["run", "private-marker"]
    entry = {"file": "app.py", "function": "run", section: {name: values} if section != "locals"
             else [{"line": 3, "name": name, "values": values}]}
    profile.write_text(json.dumps({"version": 1, "inputs": [entry]}))
    result = CliRunner().invoke(app, ["scan", str(source), "--format", "json", "--no-cache",
                                      "--runtime-inputs", str(profile)])
    assert result.exit_code == 0, result.output
    assert "private-marker" not in result.output
    finding, = json.loads(result.stdout)["findings"]
    assert finding["rule_id"] == "CG-039" and finding["confidence"] == "LOW"
    assert [e["line"] for e in finding["evidence"]] == [2, 3]


@pytest.mark.parametrize("fmt", ["table", "json", "sarif"])
@pytest.mark.parametrize("selected", [False, True])
def test_review_exit(tmp_path: Path, fmt: str, selected: bool) -> None:
    source = tmp_path / "app.py"
    source.write_text(MIXED)
    args = ["scan", str(source), "--no-cache", "--format", fmt]
    flags = ["--select-rule", "CG-038"] if selected else ["--review-dispatch"]
    res = CliRunner().invoke(app, [*args, *flags])
    assert res.exit_code == int(selected), res.output
    if fmt == "sarif":
        finding, = json.loads(res.stdout)["runs"][0]["results"]
        assert finding["level"] == "note" and finding["codeFlows"]
    elif fmt == "json":
        assert json.loads(res.stdout)["findings"][0]["rule_id"] == "CG-038"


@pytest.mark.parametrize("args", [[], ["--review-dispatch", "--confidence", "high"],
                                  ["--review-dispatch", "--ignore-rule", "CG-038"]])
def test_filters(tmp_path: Path, args: list[str]) -> None:
    source = tmp_path / "app.py"
    source.write_text(MIXED)
    res = CliRunner().invoke(app, ["scan", str(source), "--no-cache", "--format", "json", *args])
    assert not json.loads(res.stdout)["findings"]


def test_cache_isolation(tmp_path: Path) -> None:
    source = tmp_path / "app.py"
    source.write_text("import asyncio\nasync def run(key): getattr(asyncio, key)(work())")
    profile = tmp_path / "examples.json"
    cache = tmp_path / "cache"
    for key, count in [("run", 1), ("private-sample", 0), ("run", 1)]:
        entry = {"file": "app.py", "function": "run", "parameters": {"key": [key]}}
        profile.write_text(json.dumps({"version": 1, "inputs": [entry]}))
        result = CliRunner().invoke(app, ["scan", str(source), "--format", "json",
                                          "--cache-dir", str(cache), "--runtime-inputs", str(profile)])
        assert len(json.loads(result.stdout)["findings"]) == count
    assert all(b"private-sample" not in p.read_bytes() for p in cache.rglob("*") if p.is_file())


def test_inputs_cannot_downgrade_proof(tmp_path: Path) -> None:
    source = tmp_path / "app.py"
    source.write_text('import asyncio\nasync def run(key):\n    if key=="run": getattr(asyncio,key)(work())')
    profile = tmp_path / "examples.json"
    entry = {"file": "app.py", "function": "run", "parameters": {"key": ["sleep"]}}
    profile.write_text(json.dumps({"version": 1, "inputs": [entry]}))
    args = ["scan", str(source), "--format", "json", "--no-cache"]
    runner = CliRunner()
    before = runner.invoke(app, args)
    after = runner.invoke(app, [*args, "--runtime-inputs", str(profile)])
    assert before.exit_code == after.exit_code == 1
    assert json.loads(before.stdout)["findings"] == json.loads(after.stdout)["findings"]


@pytest.mark.parametrize("rule", ["CG-038", "CG-039"])
def test_manual_advice(rule: str) -> None:
    result = CliRunner().invoke(app, ["explain", rule])
    assert result.exit_code == 0
    assert "manual" in result.stdout and "CWE-664" in result.stdout


def test_helper_diff(tmp_path: Path) -> None:
    def git(*args: str) -> None:
        subprocess.run(["git", "-C", str(tmp_path), *args], capture_output=True, check=True)

    git("init")
    git("config", "user.name", "Test")
    git("config", "user.email", "test@example.invalid")
    (tmp_path / "helper.py").write_text("import asyncio\ndef choose(key): return getattr(asyncio,key)\n")
    git("add", ".")
    git("commit", "-m", "base")
    (tmp_path / "app.py").write_text('from helper import choose\nasync def job(): choose("run")(work())')
    git("add", ".")
    git("commit", "-m", "new caller")
    args = ["scan", str(tmp_path), "--no-cache", "--format", "json"]
    runner = CliRunner()
    full = json.loads(runner.invoke(app, args).stdout)["findings"]
    diff = json.loads(runner.invoke(app, [*args, "--diff-base", "HEAD~1"]).stdout)["findings"]
    assert full == diff and full[0]["rule_id"] == "CG-037"


def test_review_related_information(tmp_path: Path) -> None:
    path = tmp_path / "app.py"
    finding, = scan_source_code(MIXED, filename=str(path), config=CGuardConfig(review_dispatch=True))
    diag = diagnostic_to_dict(finding_to_diagnostic(finding, MIXED.splitlines(), path.as_uri()))
    assert all(item["location"]["uri"] == path.as_uri() for item in diag["relatedInformation"])


def test_targeted_review_suppression(tmp_path: Path) -> None:
    path = tmp_path / "app.py"
    path.write_text(MIXED.rstrip() + "  # cguard: ignore[CG-038]\n")
    result = CliRunner().invoke(app, ["scan", str(path), "--no-cache", "--review-dispatch", "--format", "json"])
    assert json.loads(result.stdout)["findings"] == []


@pytest.mark.parametrize("fmt", ["table", "json", "sarif"])
@pytest.mark.parametrize("selected", [False, True])
def test_callback_review_exit(tmp_path: Path, fmt: str, selected: bool) -> None:
    source = tmp_path / "app.py"
    source.write_text("import atexit\nasync def close(): pass\natexit.register(close if flag else safe)\n")
    args = ["scan", str(source), "--no-cache", "--format", fmt]
    flags = ["--select-rule", "CG-042"] if selected else ["--review-dispatch"]
    res = CliRunner().invoke(app, [*args, *flags])
    assert res.exit_code == int(selected), res.output
    if fmt == "sarif":
        finding, = json.loads(res.stdout)["runs"][0]["results"]
        assert finding["level"] == "note" and finding["codeFlows"]
    elif fmt == "json":
        assert json.loads(res.stdout)["findings"][0]["rule_id"] == "CG-042"


@pytest.mark.parametrize("fmt", ["json", "sarif"])
def test_scenario_outputs(tmp_path: Path, fmt: str) -> None:
    path = tmp_path / "app.py"
    path.write_text('import asyncio\nasync def run(n,k):\n    key="sleep"\n    for i in range(n):\n'
                    '        if i==k: key="run"\n    getattr(asyncio,key)(work())')
    variants = [{"parameters": {"n": [4], "k": [k]}, "environment": {"MODE": ["private-marker"]}}
                for k in (5, 2, 3)]
    profile = tmp_path / "inputs.json"
    profile.write_text(json.dumps({"version": 1, "inputs": [
        {"file": "app.py", "function": "run", "scenarios": variants}]}))
    args = ["scan", str(path), "--format", fmt, "--runtime-inputs", str(profile), "--no-cache"]
    result = CliRunner().invoke(app, args)
    assert result.exit_code == 0 and "private-marker" not in result.output
    report = json.loads(result.stdout)
    if fmt == "sarif":
        finding, = report["runs"][0]["results"]
        assert finding["ruleId"] == "CG-039" and finding["level"] == "note"
    else:
        finding, = report["findings"]
        assert finding["rule_id"] == "CG-039" and finding["confidence"] == "LOW"
    assert CliRunner().invoke(app, [*args, "--select-rule", "CG-039"]).exit_code == 1
