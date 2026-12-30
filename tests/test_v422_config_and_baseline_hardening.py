"""Regression tests for CGuardConfig root_dir fallback and Baseline UTF-8 handling."""

from __future__ import annotations

from pathlib import Path

import pytest

from concurrency_guard.baseline import Baseline
from concurrency_guard.config import load_cguard_config


def test_config_defaults_root_dir_to_config_source_parent(tmp_path: Path) -> None:
    cfg_path = tmp_path / ".cguard.toml"
    cfg_path.write_text(
        '[tool.cguard]\nexclude = ["generated/schema.py"]\n'
        '[tool.cguard.per_file_ignores]\n"api/views.py" = ["CG-025"]\n',
        encoding="utf-8",
    )
    gen_file = tmp_path / "generated" / "schema.py"
    gen_file.parent.mkdir(parents=True)
    gen_file.write_text("x = 1\n", encoding="utf-8")

    view_file = tmp_path / "api" / "views.py"
    view_file.parent.mkdir(parents=True)
    view_file.write_text("x = 1\n", encoding="utf-8")

    cfg = load_cguard_config(start_path=tmp_path)
    assert cfg.is_path_excluded(gen_file) is True
    assert cfg.is_rule_enabled("CG-025", file_path=view_file) is False


def test_baseline_load_raises_value_error_on_invalid_utf8(tmp_path: Path) -> None:
    bad_baseline = tmp_path / ".cguard-baseline.json"
    bad_baseline.write_bytes(b"\x80\x81\x82")
    with pytest.raises(ValueError, match="not valid UTF-8"):
        Baseline.load(bad_baseline)
