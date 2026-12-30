"""Regression tests for YAML custom rule scoping, file sorting, and YAML I/O errors."""

from __future__ import annotations

from pathlib import Path

import pytest

from concurrency_guard.scanner.ast_rules import (
    discover_python_files,
    load_yaml_rules,
    scan_source_code,
)


def test_custom_rule_ignores_without_context_from_inner_helper(tmp_path: Path) -> None:
    rules = [
        {
            "id": "CUSTOM-001",
            "modifies": "shared_state",
            "without_context": "state_lock",
            "message": "Unlocked write",
        }
    ]
    source = """
async def handler(state_lock):
    def inner():
        with state_lock:
            pass
    shared_state = 1
"""
    findings = scan_source_code(source, str(tmp_path / "svc.py"), custom_rules=rules)
    assert any(f.rule_id == "CUSTOM-001" and f.function_name == "handler" for f in findings)


def test_discover_python_files_returns_sorted_paths(tmp_path: Path) -> None:
    (tmp_path / "z_mod").mkdir()
    (tmp_path / "a_mod").mkdir()
    (tmp_path / "z_mod" / "b.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "z_mod" / "a.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "a_mod" / "c.py").write_text("x = 1\n", encoding="utf-8")

    discovered = [p.relative_to(tmp_path).as_posix() for p in discover_python_files(tmp_path)]
    assert discovered == ["a_mod/c.py", "z_mod/a.py", "z_mod/b.py"]


def test_load_yaml_rules_raises_value_error_on_invalid_utf8(tmp_path: Path) -> None:
    bad_file = tmp_path / "bad_rules.yaml"
    bad_file.write_bytes(b"\xff\xfe\xfd")
    with pytest.raises(ValueError, match="Unable to read rule YAML"):
        load_yaml_rules(bad_file)
