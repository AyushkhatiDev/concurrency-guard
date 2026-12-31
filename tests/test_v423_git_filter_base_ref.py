"""Regression tests for git_filter base_ref validation."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from concurrency_guard.scanner.git_filter import get_changed_python_files


def test_git_filter_rejects_empty_or_whitespace_base_ref(tmp_path: Path) -> None:
    subprocess.run(["git", "init"], cwd=tmp_path, check=True, capture_output=True)
    with pytest.raises(ValueError, match="must not be empty"):
        get_changed_python_files(tmp_path, base_ref="   ")
