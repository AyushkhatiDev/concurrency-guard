"""Regression tests for un-resolved caller ParsedModule key normalization in engine."""

from __future__ import annotations

from pathlib import Path

import pytest

from concurrency_guard.engine import ParsedModule, scan_project_parallel


def test_scan_project_parallel_normalizes_relative_parsed_module_keys(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    mod = Path("app.py")
    code = "import time\nasync def slow():\n    time.sleep(0.1)\n"
    mod.write_text(code, encoding="utf-8")

    pm = ParsedModule.from_source(code, path="app.py")
    findings = scan_project_parallel([mod], roots=[tmp_path], parsed_modules={mod: pm})
    assert any(f.rule_id == "CG-025" for f in findings)
