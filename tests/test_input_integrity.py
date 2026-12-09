from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from concurrency_guard.baseline import Baseline
from concurrency_guard.cli import app
from concurrency_guard.config import parse_toml_config


def reject_option(root: Path, setting: str) -> None:
    path = root / ".cguard.toml"
    path.write_text(setting)
    with pytest.raises(ValueError):
        parse_toml_config(path)


@pytest.mark.parametrize("bad", ['"oops"', "[1]", '[" "]'])
def test_select(tmp_path: Path, bad: str) -> None:
    reject_option(tmp_path, f"select = {bad}")


@pytest.mark.parametrize("bad", ['"oops"', "[1]", '[" "]'])
def test_ignore(tmp_path: Path, bad: str) -> None:
    reject_option(tmp_path, f"ignore = {bad}")


@pytest.mark.parametrize("bad", ['"oops"', "[1]", '[" "]'])
def test_exclude(tmp_path: Path, bad: str) -> None:
    reject_option(tmp_path, f"exclude = {bad}")


@pytest.mark.parametrize("bad", ['"oops"', "[1]", '[" "]'])
def test_custom_lock_names(tmp_path: Path, bad: str) -> None:
    reject_option(tmp_path, f"custom_lock_names = {bad}")


def test_cache(tmp_path: Path) -> None:
    reject_option(tmp_path, 'cache = "false"')


def test_cross_file(tmp_path: Path) -> None:
    reject_option(tmp_path, 'cross_file = "false"')


def test_baseline_path(tmp_path: Path) -> None:
    reject_option(tmp_path, "baseline = false")


def test_rules_file_path(tmp_path: Path) -> None:
    reject_option(tmp_path, "rules_file = false")


@pytest.mark.parametrize("value", ["true", "-1", "2.5"])
def test_jobs(tmp_path: Path, value: str) -> None:
    reject_option(tmp_path, f"jobs = {value}")


def test_confidence(tmp_path: Path) -> None:
    reject_option(tmp_path, 'confidence = "critical"')


def test_per_file_policy(tmp_path: Path) -> None:
    reject_option(tmp_path, '[per_file_ignores]\n"wallet.py" = [true]')


def test_empty_plugin_path(tmp_path: Path) -> None:
    reject_option(tmp_path, 'plugins = ["  "]')


def test_static_markdown_does_not_import_target(tmp_path: Path) -> None:
    path = tmp_path / "job.py"
    path.write_text("raise SystemExit(87)\n")
    out = tmp_path / "pr_report.md"
    result = CliRunner().invoke(app, ["report", str(path), "-o", str(out)])
    assert result.exit_code == 0 and out.is_file()


def test_encoded_markdown_input(tmp_path: Path) -> None:
    source = tmp_path / "job.py"
    source.write_bytes(b"# coding: latin-1\n# caf\xe9\n")
    result = CliRunner().invoke(app, ["report", str(source), "-o", str(tmp_path / "pr_report.md")])
    assert result.exit_code == 0


@pytest.mark.parametrize("command", ["scan", "fix"])
def test_unknown_revision(tmp_path: Path, command: str) -> None:
    import subprocess

    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    result = CliRunner().invoke(app, [command, str(tmp_path), "--base-ref", "missing-ref"])
    assert result.exit_code == 2 and "missing-ref" in result.output


def test_changed_only_outside_git(tmp_path: Path) -> None:
    result = CliRunner().invoke(app, ["scan", str(tmp_path), "--changed-only"])
    assert result.exit_code == 2 and "Changed-file selection" in result.output


def test_invalid_baseline_confidence_preserves_output(tmp_path: Path) -> None:
    out = tmp_path / "baseline.json"
    out.write_text("original")
    r = CliRunner().invoke(app, ["baseline", "create", str(tmp_path), "-o", str(out), "--confidence", "bad"])
    assert r.exit_code == 2 and out.read_text() == "original"


def test_invalid_module_preserves_existing_snapshot(tmp_path: Path) -> None:
    (tmp_path / "bad.py").write_text("def broken(:")
    target = tmp_path / "known.json"
    target.write_text("original")
    result = CliRunner().invoke(app, ["baseline", "create", str(tmp_path), "-o", str(target)])
    assert result.exit_code == 2 and target.read_text() == "original"


def test_incomplete_baseline_is_not_an_empty_snapshot() -> None:
    with pytest.raises(ValueError, match="findings"):
        Baseline.from_json("{}")


@pytest.mark.parametrize("version", [2, True, 1.5])
def test_unsupported_schema(version: object) -> None:
    with pytest.raises(ValueError, match="version"):
        Baseline.from_json(json.dumps({"version": version, "findings": []}))


def test_truncated_snapshot_count() -> None:
    with pytest.raises(ValueError, match="total_baselined"):
        Baseline.from_json('{"total_baselined": 5, "findings": []}')


def test_report_output_collision(tmp_path: Path) -> None:
    path = tmp_path / "source.py"
    path.write_text("value = 42")
    result = CliRunner().invoke(app, ["report", str(path), "-o", str(path)])
    assert result.exit_code == 2 and path.read_text() == "value = 42"


def test_strict_scan_names_unparsed_file(tmp_path: Path) -> None:
    (tmp_path / "broken.py").write_text("if")
    result = CliRunner().invoke(app, ["scan", str(tmp_path), "--strict-inputs", "--no-cache"])
    assert result.exit_code == 2 and "broken.py" in result.output
