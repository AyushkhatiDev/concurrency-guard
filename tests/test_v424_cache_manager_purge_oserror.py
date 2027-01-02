"""Regression tests for CacheManager.purge_stale_entries handling OSError on stat/exists."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

from concurrency_guard.cache.manager import CacheManager


def test_purge_stale_entries_treats_unstatable_paths_as_stale(tmp_path: Path) -> None:
    sample = tmp_path / "app.py"
    sample.write_text("x = 1\n", encoding="utf-8")
    db = tmp_path / ".cguard_cache.db"
    mgr = CacheManager(db, "4.22.0", "rules")
    mgr.update_cache(sample, [])
    assert mgr.get_entry_count() == 1

    with patch.object(Path, "exists", side_effect=OSError("io error")):
        mgr.purge_stale_entries({sample})
    assert mgr.get_entry_count() == 0
