"""Regression tests for config, baseline, cache, and parallel engine hardening."""
from __future__ import annotations

from pathlib import Path

from concurrency_guard.baseline import BaselineEntry
from concurrency_guard.cache.file_cache import FileCache
from concurrency_guard.cache.manager import CacheManager
from concurrency_guard.config import load_cguard_config
from concurrency_guard.engine import scan_project_parallel


def test_config_parses_review_dispatch_and_deduplicates_lists(tmp_path: Path) -> None:
    """parse_toml_config loads review_dispatch and deduplicates select/ignore/exclude."""
    pyproject = tmp_path / "pyproject.toml"
    pyproject.write_text(
        "[tool.cguard]\n"
        "review_dispatch = true\n"
        'select = ["cg-001", "CG-001", "cg-002"]\n'
        'ignore = ["cg-025", "CG-025"]\n'
        'exclude = ["build", "build", "dist"]\n',
        encoding="utf-8",
    )
    cfg = load_cguard_config(start_path=tmp_path)
    assert cfg.review_dispatch is True
    assert cfg.select == ["CG-001", "CG-002"]
    assert cfg.ignore == ["CG-025"]
    assert cfg.exclude == ["build", "dist"]


def test_baseline_entry_from_dict_normalizes_empty_function_and_rule_id() -> None:
    """BaselineEntry.from_dict defaults blank functions to <module> and uppercases rule_id."""
    entry = BaselineEntry.from_dict(
        {
            "fingerprint": "abc",
            "rule_id": " cg-001 ",
            "file": "app.py",
            "function": "   ",
            "line": 5,
            "message": "m",
        }
    )
    assert entry.rule_id == "CG-001"
    assert entry.function == "<module>"


def test_cache_manager_entry_count_and_file_cache_temp_purge(tmp_path: Path) -> None:
    """CacheManager.get_entry_count and FileCache.clear behave cleanly."""
    sample = tmp_path / "sample.py"
    sample.write_text("x = 1\n", encoding="utf-8")

    mgr = CacheManager(tmp_path / "cache.db", "4.20.0", "hash")
    assert mgr.get_entry_count() == 0
    mgr.update_cache(sample, [])
    assert mgr.get_entry_count() == 1
    mgr.clear_cache()
    assert mgr.get_entry_count() == 0

    fc = FileCache(cache_dir=tmp_path / ".cguard_cache")
    fc.cache_dir.mkdir(parents=True, exist_ok=True)
    stale_tmp = fc.cache_dir / "tmp_abandoned_write"
    stale_tmp.write_text("partial", encoding="utf-8")
    removed = fc.clear()
    assert removed >= 1
    assert not stale_tmp.exists()


def test_engine_scan_project_parallel_deduplicates_resolved_paths(tmp_path: Path) -> None:
    """Duplicate resolved/aliased paths in input list produce single finding set."""
    mod = tmp_path / "svc.py"
    mod.write_text(
        "import time\n\n"
        "async def slow():\n"
        "    time.sleep(1)\n",
        encoding="utf-8",
    )
    findings = scan_project_parallel([mod, tmp_path / "." / "svc.py"], roots=[tmp_path])
    assert len([f for f in findings if f.rule_id == "CG-025"]) == 1
