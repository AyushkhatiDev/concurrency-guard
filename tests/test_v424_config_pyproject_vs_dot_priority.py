"""Regression tests for configuration discovery precedence (.cguard.toml > cguard.toml > pyproject.toml)."""

from __future__ import annotations

from pathlib import Path

from concurrency_guard.config import find_config_file


def test_find_config_file_respects_canonical_discovery_priority(tmp_path: Path) -> None:
    pyproject = tmp_path / "pyproject.toml"
    pyproject.write_text('[tool.cguard]\nconfidence = "low"\n', encoding="utf-8")
    plain = tmp_path / "cguard.toml"
    plain.write_text('confidence = "medium"\n', encoding="utf-8")
    assert find_config_file(tmp_path) == plain

    hidden = tmp_path / ".cguard.toml"
    hidden.write_text('confidence = "high"\n', encoding="utf-8")
    assert find_config_file(tmp_path) == hidden
