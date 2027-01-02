"""Regression tests for headless verifier empty name and baseline failure guards."""

from __future__ import annotations

from pathlib import Path

import pytest

from concurrency_guard.runner.runtime_verifier import load_function, verify_function


def test_headless_verifier_rejects_empty_name_and_failing_baseline(tmp_path: Path) -> None:
    mod = tmp_path / "broken.py"
    mod.write_text(
        "STATE = {'count': 0}\n"
        "def bad(state):\n"
        "    raise RuntimeError('boom')\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="must not be empty"):
        load_function(mod, "   ")

    with pytest.raises(ValueError, match="Baseline invocation"):
        verify_function(mod, "bad", workers=2)
