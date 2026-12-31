"""Regression tests for dotfile path preservation in gh_review._normalize_path."""

from __future__ import annotations

from pathlib import Path

from concurrency_guard.gh_review import _normalize_path


def test_normalize_path_preserves_leading_dot_in_dotfiles(tmp_path: Path) -> None:
    dot_mod = tmp_path / ".custom_hooks.py"
    dot_mod.write_text("x = 1\n", encoding="utf-8")
    assert _normalize_path(str(dot_mod), repo_root=tmp_path) == ".custom_hooks.py"
