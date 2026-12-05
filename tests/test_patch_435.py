from __future__ import annotations

from pathlib import Path


def test_watch_reads_encoding_cookie(tmp_path: Path) -> None:
    from concurrency_guard.watch import _scan_files

    path = tmp_path / "job.py"
    path.write_bytes(b"# coding: latin-1\n# caf\xe9\nimport time\nasync def job(): time.sleep(1)\n")
    findings, errors = _scan_files([path])
    assert not errors and [f.rule_id for f in findings] == ["CG-025"]


def test_watch_uses_inline_suppressions(tmp_path: Path) -> None:
    from concurrency_guard.watch import _scan_files

    path = tmp_path / "job.py"
    path.write_text("import time\nasync def job():\n    time.sleep(1)  # cg:ignore[CG-025]\n")
    assert _scan_files([path]) == ([], [])


def test_watch_reports_syntax_failure(tmp_path: Path) -> None:
    from concurrency_guard.watch import _scan_files

    path = tmp_path / "bad.py"
    path.write_text("def :")
    _, errors = _scan_files([path])
    assert len(errors) == 1 and str(path) in errors[0]


def test_watch_partial_result_summary() -> None:
    from concurrency_guard.watch import WatchResult, _format_terminal_output

    result = WatchResult(1, 1, 1, [], 0, ["unreadable"])
    output = _format_terminal_output(result, colorize=False)
    assert "Scan incomplete" in output and "No concurrency issues" not in output


def test_watch_timestamp_only_change(tmp_path: Path) -> None:
    import os

    from concurrency_guard.watch import _detect_changes

    path = tmp_path / "job.py"
    path.write_text("pass")
    _, previous = _detect_changes([path], {})
    os.utime(path, (100, 100))
    assert _detect_changes([path], previous)[0] == []


def test_failed_digest_is_not_a_snapshot(tmp_path: Path) -> None:
    from unittest.mock import patch

    from concurrency_guard.watch import _snapshot_file

    path = tmp_path / "job.py"
    path.touch()
    with patch("concurrency_guard.watch._compute_sha256", return_value=""):
        assert _snapshot_file(path) is None
