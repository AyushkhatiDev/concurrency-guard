"""Regression tests for call_graph and project_graph hardening."""
from __future__ import annotations

import ast
from pathlib import Path
from unittest.mock import patch

from concurrency_guard.project_graph import ProjectSymbolGraph
from concurrency_guard.scanner.ast_rules import scan_directory
from concurrency_guard.scanner.call_graph import _has_ast_query_lock


def test_call_graph_has_ast_query_lock_accepts_keyword_arg_across_modules(tmp_path: Path) -> None:
    """Cross-module db.get(..., with_for_update=True) clears CG-001 false positives."""
    call_node = ast.parse("await db.get(Wallet, uid, with_for_update=True)", mode="eval").body
    assert _has_ast_query_lock(call_node) is True

    repo = tmp_path / "repo.py"
    repo.write_text(
        "async def fetch_locked(db, uid: int):\n"
        "    return await db.get(Wallet, uid, with_for_update=True)\n",
        encoding="utf-8",
    )
    router = tmp_path / "router.py"
    router.write_text(
        "from repo import fetch_locked\n\n"
        "async def debit(db, uid: int):\n"
        "    wallet = await fetch_locked(db, uid)\n"
        "    wallet.balance -= 1\n"
        "    await db.commit()\n",
        encoding="utf-8",
    )
    findings = [f for f in scan_directory(tmp_path) if f.rule_id == "CG-001"]
    assert findings == []


def test_project_symbol_graph_handles_disjoint_commonpath_roots(tmp_path: Path) -> None:
    """ProjectSymbolGraph.build falls back gracefully if os.path.commonpath raises ValueError."""
    mod = tmp_path / "sample.py"
    mod.write_text("x = 1\n", encoding="utf-8")

    with patch("concurrency_guard.project_graph.os.path.commonpath", side_effect=ValueError("cross-drive")):
        graph = ProjectSymbolGraph.build([mod])
    assert mod.resolve() in graph.module_trees
