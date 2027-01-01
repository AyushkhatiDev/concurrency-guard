"""Regression tests for standalone [concurrency-guard] TOML config tables."""

from __future__ import annotations

from pathlib import Path

from concurrency_guard.config import load_cguard_config


def test_standalone_cguard_toml_accepts_concurrency_guard_table(tmp_path: Path) -> None:
    (tmp_path / ".cguard.toml").write_text(
        '[concurrency-guard]\nconfidence = "high"\nignore = ["CG-025"]\n',
        encoding="utf-8",
    )
    cfg = load_cguard_config(start_path=tmp_path)
    assert cfg.confidence == "high"
    assert cfg.ignore == ["CG-025"]
