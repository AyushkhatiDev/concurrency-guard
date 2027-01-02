"""Regression tests for PluginError on invalid plugin path entries."""

from __future__ import annotations

from pathlib import Path

import pytest

from concurrency_guard.plugins import PluginError, load_plugins


def test_load_plugins_rejects_empty_and_non_string_entries(tmp_path: Path) -> None:
    with pytest.raises(PluginError, match="non-empty string"):
        load_plugins(tmp_path, [""])

    with pytest.raises(PluginError, match="non-empty string"):
        load_plugins(tmp_path, [123])  # type: ignore[list-item]
