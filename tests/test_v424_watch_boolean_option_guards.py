"""Regression tests for boolean interval and max_cycles validation in watch_project."""

from __future__ import annotations

from pathlib import Path

import pytest

from concurrency_guard.watch import watch_project


def test_watch_project_rejects_boolean_interval_and_max_cycles(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="Polling interval"):
        watch_project(tmp_path, interval=True, once=True)

    with pytest.raises(ValueError, match="Maximum cycles"):
        watch_project(tmp_path, max_cycles=True)
