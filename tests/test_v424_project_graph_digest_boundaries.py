"""Regression tests for length-prefixed dependency digest hashing in ProjectSymbolGraph."""

from __future__ import annotations

from pathlib import Path

from concurrency_guard.project_graph import ProjectSymbolGraph


def test_dependency_digest_changes_when_imported_module_changes(tmp_path: Path) -> None:
    dep = tmp_path / "repo.py"
    main = tmp_path / "api.py"
    dep.write_text("VAL = 1\n", encoding="utf-8")
    main.write_text("from repo import VAL\n", encoding="utf-8")

    g1 = ProjectSymbolGraph.build([dep, main], roots=[tmp_path])
    d1 = g1.get_dependency_digest(main)
    assert d1

    dep.write_text("VAL = 2\n", encoding="utf-8")
    g2 = ProjectSymbolGraph.build([dep, main], roots=[tmp_path])
    d2 = g2.get_dependency_digest(main)
    assert d1 != d2
