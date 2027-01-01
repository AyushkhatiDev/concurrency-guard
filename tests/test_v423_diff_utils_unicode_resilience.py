"""Regression tests for DiffGenerator handling UnicodeError during patch generation."""

from __future__ import annotations

from concurrency_guard.patcher.diff_utils import DiffGenerator


def test_diff_generator_handles_unicode_error_cleanly() -> None:
    def broken_patch(_src: str) -> str:
        raise UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid byte")

    gen = DiffGenerator(patch_fn=broken_patch)
    result = gen.generate_diff("x = 1\n", filepath="app.py")
    assert result.is_valid is False
    assert result.patched_code == ""
    assert "invalid byte" in (result.error_message or "")
