"""Regression tests for CST fixer stacked scopes, mode= keyword, and symlink diff paths."""

from __future__ import annotations

from pathlib import Path

import libcst as cst
import pytest

from concurrency_guard.patcher.cst_fixer import SharedStateLockTransformer, fix_file


def test_shared_state_fixer_preserves_outer_async_scope_across_nested_def() -> None:
    source = """
import asyncio

cache: set[str] = set()

async def worker(k: str) -> None:
    def inner_helper() -> str:
        return "done"
    cache.discard(inner_helper())
    await asyncio.sleep(0)
"""
    transformed = cst.parse_module(source).visit(
        SharedStateLockTransformer({"worker"}, asynchronous=True)
    ).code
    assert "async with _cguard_async_lock:" in transformed


def test_file_lock_fixer_handles_keyword_mode_write(tmp_path: Path) -> None:
    target = tmp_path / "writer.py"
    target.write_text(
        'def write_log(msg: str) -> None:\n'
        '    for _ in range(2):\n'
        '        with open("app.log", mode="w", encoding="utf-8") as fh:\n'
        '            fh.write(msg)\n',
        encoding="utf-8",
    )
    res = fix_file(target, rules={"CG-009"}, dry_run=True, write_to_disk=False)
    assert res.modified is True
    assert "FileLock" in res.code


def test_fix_file_resolves_symlinked_diff_header(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real_dir = tmp_path / "real"
    real_dir.mkdir()
    target = real_dir / "mod.py"
    target.write_text(
        'import time\nasync def run() -> None:\n    time.sleep(0.1)\n',
        encoding="utf-8",
    )
    link_dir = tmp_path / "link"
    link_dir.symlink_to(real_dir)
    monkeypatch.chdir(real_dir)
    res = fix_file(link_dir / "mod.py", rules={"CG-025"}, dry_run=True, write_to_disk=False)
    assert "--- a/mod.py" in res.unified_diff
    assert "+++ b/mod.py" in res.unified_diff
