from pathlib import Path

import pytest

from concurrency_guard.cache.manager import compute_cache_key, dict_to_finding


def test_cache_component_boundaries() -> None:
    assert compute_cache_key(b"a1", "2", "rules") != compute_cache_key(b"a", "12", "rules")


def test_cached_range_must_be_ordered() -> None:
    with pytest.raises(ValueError):
        dict_to_finding({"rule_id": "CG-031", "lineno": 5, "end_lineno": 2})


def test_cached_evidence_coordinates() -> None:
    with pytest.raises(ValueError):
        dict_to_finding({"rule_id": "CG-031", "evidence": [{"line": 0, "column": -1, "message": "site", "file": "job.py"}]})


def test_locked_database_is_not_corruption() -> None:
    import sqlite3
    from concurrency_guard.cache.manager import CacheManager

    assert not CacheManager._is_corruption(sqlite3.OperationalError("database is locked"))
    assert CacheManager._is_corruption(sqlite3.DatabaseError("file is not a database"))


def test_clear_unavailable_cache_directory(tmp_path: Path) -> None:
    from concurrency_guard.cache.file_cache import FileCache

    path = tmp_path / "cache"
    path.touch()
    assert FileCache(path).clear() == 0
