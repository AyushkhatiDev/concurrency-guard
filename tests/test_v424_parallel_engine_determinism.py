"""Determinism tests for parallel engine scanning across worker counts."""

from __future__ import annotations

from pathlib import Path

from concurrency_guard.engine import scan_directory_parallel


def test_parallel_scan_jobs_1_and_4_produce_identical_sorted_results(tmp_path: Path) -> None:
    for idx in range(25):
        mod = tmp_path / f"mod_{idx:02d}.py"
        mod.write_text(
            f"import time\nasync def task_{idx}():\n    time.sleep(0.01)\n",
            encoding="utf-8",
        )
    res1 = scan_directory_parallel(tmp_path, jobs=1)
    res4 = scan_directory_parallel(tmp_path, jobs=4)
    assert [(f.filename, f.lineno, f.rule_id) for f in res1] == [
        (f.filename, f.lineno, f.rule_id) for f in res4
    ]
    assert len(res1) == 25
