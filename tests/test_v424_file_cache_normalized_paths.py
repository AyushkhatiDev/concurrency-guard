"""Regression tests for normalized path cache keys in FileCache."""

from __future__ import annotations

from pathlib import Path

import pytest

from concurrency_guard.cache.file_cache import FileCache
from concurrency_guard.scanner.ast_rules import ASTFinding


def test_file_cache_normalizes_dot_segments_for_hits(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    src = tmp_path / "svc.py"
    src.write_text("x = 1\n", encoding="utf-8")

    cache = FileCache(cache_dir=tmp_path / ".cguard_cache")
    finding = ASTFinding("CG-001", "svc.py", 1, "f", "msg", "fix")
    cache.set(Path("./svc.py"), [finding])

    loaded = cache.get(Path("svc.py"))
    assert loaded is not None
    assert len(loaded) == 1
    assert cache.hits == 1
