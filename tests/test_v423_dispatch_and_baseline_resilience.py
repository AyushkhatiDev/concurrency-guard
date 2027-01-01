"""Regression tests for dispatch scalar digit validation and baseline OSError handling."""

from __future__ import annotations

import ast
from pathlib import Path
from unittest.mock import patch

from concurrency_guard.baseline import normalize_relative_path
from concurrency_guard.dispatch import State, narrow


def test_dispatch_and_baseline_edge_cases(tmp_path: Path) -> None:
    state = State(values={"n": frozenset({"scalar:--5"})})
    cmp_node = ast.parse("n == -5", mode="eval").body
    narrow(cmp_node, state, True)
    assert state.values["n"] == frozenset({"scalar:--5"})

    with patch.object(Path, "resolve", side_effect=OSError("stat failed")):
        assert normalize_relative_path(r".\pkg\mod.py") == "pkg/mod.py"
