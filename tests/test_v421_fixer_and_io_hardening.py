"""Regression tests for LibCST transformers and atomic_io hardening."""
from __future__ import annotations

from pathlib import Path

import libcst as cst
from libcst.metadata import MetadataWrapper

from concurrency_guard.atomic_io import atomic_write_text
from concurrency_guard.patcher.cst_fixer import AsyncSleepTransformer, WithForUpdateTransformer


def test_with_for_update_transformer_preserves_outer_scope_across_nested_def() -> None:
    """Nested helper functions inside target route do not cancel outer with_for_update rewrites."""
    code = (
        "async def pay(db, uid):\n"
        "    def helper():\n"
        "        return 1\n"
        "    row = await db.scalar(select(Wallet).where(Wallet.id == uid))\n"
        "    row.balance -= 1\n"
        "    await db.commit()\n"
    )
    updated = MetadataWrapper(cst.parse_module(code)).visit(WithForUpdateTransformer({"pay"})).code
    assert ".with_for_update()" in updated


def test_async_sleep_transformer_rewrites_from_import_sleep_without_target_lines() -> None:
    """AsyncSleepTransformer rewrites `from time import sleep; sleep(1)` even without target_lines."""
    code = (
        "import asyncio\n"
        "from time import sleep\n\n"
        "async def wait():\n"
        "    sleep(1)\n"
    )
    updated = MetadataWrapper(cst.parse_module(code)).visit(AsyncSleepTransformer()).code
    assert "await asyncio.sleep(1)" in updated


def test_atomic_write_text_creates_missing_parent_directory(tmp_path: Path) -> None:
    """atomic_write_text creates parent directories automatically when missing."""
    nested = tmp_path / "deep" / "nested" / "out.json"
    atomic_write_text(nested, '{"ok": true}\n')
    assert nested.read_text(encoding="utf-8") == '{"ok": true}\n'
