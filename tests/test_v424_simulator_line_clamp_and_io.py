"""Regression tests for line clamping and OSError tolerance in extract_execution_steps."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

from concurrency_guard.scanner.ast_rules import ASTFinding
from concurrency_guard.simulator import extract_execution_steps


def test_extract_execution_steps_clamps_lineno_and_survives_oserror(tmp_path: Path) -> None:
    src = tmp_path / "app.py"
    src.write_text("x = 1\n", encoding="utf-8")
    finding = ASTFinding("CG-001", str(src), -5, "missing_fn", "Unlocked", "Use lock")

    with patch.object(Path, "read_text", side_effect=OSError("perm denied")):
        read_ln, mutate_ln, commit_ln, steps = extract_execution_steps(finding)
    assert read_ln == 1
    assert mutate_ln == 1
    assert commit_ln == 1
    assert len(steps) == 4
