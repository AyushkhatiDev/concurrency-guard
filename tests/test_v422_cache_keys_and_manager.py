"""Regression tests for length-prefixed cache keys and CacheManager error tolerance."""

from __future__ import annotations

from pathlib import Path

from concurrency_guard.cache.file_cache import compute_cache_key as file_cache_key
from concurrency_guard.cache.manager import CacheManager
from concurrency_guard.cache.manager import compute_cache_key as mgr_cache_key


def test_compute_cache_key_prevents_boundary_collisions() -> None:
    k1 = file_cache_key(b"ab", "1.0", None, "cd", "ef")
    k2 = file_cache_key(b"a", "b1.0", None, "cd", "ef")
    assert k1 != k2

    m1 = mgr_cache_key(b"ab", "1.0", "cd", "ef")
    m2 = mgr_cache_key(b"a", "b1.0", "cd", "ef")
    assert m1 != m2


def test_cache_manager_update_cache_ignores_non_serializable_findings(tmp_path: Path) -> None:
    db_path = tmp_path / ".cguard_cache" / "cache.db"
    sample = tmp_path / "sample.py"
    sample.write_text("x = 1\n", encoding="utf-8")

    mgr = CacheManager(db_path, scanner_version="test", rules_hash="abc")
    mgr.update_cache(sample, [{"bad": object()}])
    assert mgr.get_cached_findings(sample) is None
