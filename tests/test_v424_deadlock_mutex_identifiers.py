"""Regression tests for mutex parameter lock detection in project_deadlocks."""

from __future__ import annotations

import ast
from pathlib import Path

from concurrency_guard.deadlock_graph import project_deadlocks
from concurrency_guard.project_graph import ProjectSymbolGraph


def test_project_deadlocks_detects_inverted_mutex_acquisitions(tmp_path: Path) -> None:
    mod_a = tmp_path / "a.py"
    mod_b = tmp_path / "b.py"
    mod_a.write_text(
        "def f1(alpha_mutex, beta_mutex):\n"
        "    with alpha_mutex:\n"
        "        with beta_mutex:\n"
        "            pass\n",
        encoding="utf-8",
    )
    mod_b.write_text(
        "def f2(alpha_mutex, beta_mutex):\n"
        "    with beta_mutex:\n"
        "        with alpha_mutex:\n"
        "            pass\n",
        encoding="utf-8",
    )
    modules = [
        (mod_a.resolve(), ast.parse(mod_a.read_text(encoding="utf-8"))),
        (mod_b.resolve(), ast.parse(mod_b.read_text(encoding="utf-8"))),
    ]
    graph = ProjectSymbolGraph.build([mod_a, mod_b], roots=[tmp_path])
    findings = list(project_deadlocks(modules, graph))
    assert any(f.rule_id == "CG-029" for f in findings)
