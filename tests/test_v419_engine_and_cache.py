"""Regression tests for engine root filtering, diff_scope canonicalization, and cache suppression parity."""

from __future__ import annotations

import subprocess
from pathlib import Path

from concurrency_guard.cache.file_cache import FileCache
from concurrency_guard.config import CGuardConfig
from concurrency_guard.diff_scope import changed_python_paths
from concurrency_guard.engine import scan_directory_parallel
from concurrency_guard.scanner.ast_rules import scan_file
from concurrency_guard.scanner.suppression import SuppressionFilter


def test_file_cache_hit_preserves_suppressed_count(tmp_path: Path) -> None:
    target = tmp_path / "svc.py"
    target.write_text(
        "import time\nasync def run():\n    time.sleep(1)  # cguard: ignore[CG-025]\n",
        encoding="utf-8",
    )
    cache = FileCache(cache_dir=tmp_path / ".cguard_cache", enabled=True)

    f1_filter = SuppressionFilter()
    res1 = scan_file(target, cache_manager=cache, suppression_filter=f1_filter)
    assert res1 == []
    assert f1_filter.suppressed_count == 1

    f2_filter = SuppressionFilter()
    res2 = scan_file(target, cache_manager=cache, suppression_filter=f2_filter)
    assert res2 == []
    assert cache.hits == 1
    assert f2_filter.suppressed_count == 1


def test_engine_per_file_ignores_respects_root_dir(tmp_path: Path) -> None:
    services = tmp_path / "services"
    services.mkdir()
    mod = services / "cache_mod.py"
    mod.write_text(
        "shared = {}\nasync def update():\n    alias = shared\n    alias['x'] = 1\n",
        encoding="utf-8",
    )
    cfg = CGuardConfig(per_file_ignores={"services/*.py": ["CG-015"]})
    findings = scan_directory_parallel(tmp_path, config=cfg)
    assert not any(f.rule_id == "CG-015" for f in findings)


def test_diff_scope_changed_python_paths_resolves_symlinks(tmp_path: Path) -> None:
    repo = tmp_path / "real_repo"
    repo.mkdir()
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True, capture_output=True)

    app = repo / "app.py"
    app.write_text("x = 1\n", encoding="utf-8")
    subprocess.run(["git", "add", "app.py"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "branch", "-M", "main"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "checkout", "-b", "feat"], cwd=repo, check=True, capture_output=True)

    app.write_text("x = 2\n", encoding="utf-8")
    subprocess.run(["git", "add", "app.py"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "update"], cwd=repo, check=True, capture_output=True)

    link_dir = tmp_path / "symlink_repo"
    link_dir.symlink_to(repo)

    changed = changed_python_paths(link_dir, "main")
    assert app.resolve() in changed
    assert all(p == p.resolve() for p in changed)
