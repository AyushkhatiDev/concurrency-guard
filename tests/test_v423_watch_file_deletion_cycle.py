"""Regression tests for watch_project file deletion handling across cycles."""

from __future__ import annotations

import io
from pathlib import Path

import pytest

from concurrency_guard.config import CGuardConfig
from concurrency_guard.watch import _detect_changes, _snapshot_file, watch_project


def test_watch_emits_cycle_when_tracked_file_removed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    f = tmp_path / "temp_mod.py"
    f.write_text("import time\nasync def s():\n    time.sleep(0.1)\n", encoding="utf-8")

    # Delete file right before cycle 2 via _detect_changes wrapper
    import concurrency_guard.watch as watch_mod

    orig_detect = _detect_changes
    calls = 0

    def delete_on_second(
        py_files: list[Path], prev: dict[Path, watch_mod.FileSnapshot]
    ) -> tuple[list[Path], dict[Path, watch_mod.FileSnapshot]]:
        nonlocal calls
        calls += 1
        f.unlink(missing_ok=True)
        return orig_detect([], prev)

    monkeypatch.setattr(watch_mod, "_detect_changes", delete_on_second)
    out = io.StringIO()
    results = watch_project(tmp_path, interval=0.0, max_cycles=2, config=CGuardConfig(), output_stream=out, colorize=False)
    assert len(results) == 2
    assert results[0].scanned_files == 1
    assert len(results[0].findings) >= 1
    assert _snapshot_file(f) is None
