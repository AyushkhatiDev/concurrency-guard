"""Regression tests for cguard package compatibility mirror modules."""

from __future__ import annotations

import importlib
import sys
from pathlib import Path

import cguard.ast_rules as cguard_ast_rules
import cguard.atomic_io as cguard_atomic_io
import cguard.source_io as cguard_source_io
from concurrency_guard.atomic_io import atomic_write_text
from concurrency_guard.scanner.ast_rules import scan_source_code
from concurrency_guard.source_io import read_python_source


def test_cguard_compat_modules_match_concurrency_guard_exports(tmp_path: Path) -> None:
    assert "cguard.ast_rules" in sys.modules
    assert "cguard.atomic_io" in sys.modules
    assert "cguard.source_io" in sys.modules

    assert cguard_ast_rules.scan_source_code is scan_source_code
    assert cguard_atomic_io.atomic_write_text is atomic_write_text
    assert cguard_source_io.read_python_source is read_python_source

    reloaded = importlib.import_module("cguard.source_io")
    target = tmp_path / "demo.py"
    cguard_atomic_io.atomic_write_text(target, "answer = 42\n")
    assert reloaded.read_python_source(target) == "answer = 42\n"
