"""Regression tests for trimming whitespace from rules_file and baseline in TOML."""

from __future__ import annotations

from pathlib import Path

from concurrency_guard.config import load_cguard_config


def test_toml_config_trims_rules_file_and_baseline_paths(tmp_path: Path) -> None:
    (tmp_path / ".cguard.toml").write_text(
        '[cguard]\nrules_file = "  rules.yaml "\nbaseline = " .cguard-baseline.json\t"\n',
        encoding="utf-8",
    )
    cfg = load_cguard_config(start_path=tmp_path)
    assert cfg.rules_file == "rules.yaml"
    assert cfg.baseline == ".cguard-baseline.json"
