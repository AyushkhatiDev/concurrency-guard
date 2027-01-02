"""Regression tests for multi-level relative import lock propagation in ProjectSymbolGraph."""

from __future__ import annotations

from pathlib import Path

from concurrency_guard.engine import scan_project_parallel
from concurrency_guard.scanner.ast_rules import discover_python_files


def test_project_graph_propagates_with_for_update_across_relative_parent_import(tmp_path: Path) -> None:
    pkg = tmp_path / "app"
    repos = pkg / "repositories"
    routers = pkg / "routers"
    repos.mkdir(parents=True)
    routers.mkdir(parents=True)
    for d in (pkg, repos, routers):
        (d / "__init__.py").write_text("", encoding="utf-8")

    (repos / "wallet.py").write_text(
        "from sqlalchemy import select\n"
        "async def fetch_locked(db, uid: int):\n"
        "    res = await db.execute(select(Wallet).where(Wallet.id == uid).with_for_update())\n"
        "    return res.scalar_one()\n",
        encoding="utf-8",
    )
    (routers / "checkout.py").write_text(
        "from ..repositories.wallet import fetch_locked\n"
        "async def checkout(db, uid: int):\n"
        "    w = await fetch_locked(db, uid)\n"
        "    w.balance -= 10\n"
        "    await db.commit()\n",
        encoding="utf-8",
    )
    files = discover_python_files(tmp_path)
    findings = scan_project_parallel(files, roots=[tmp_path])
    assert [f for f in findings if f.rule_id == "CG-001"] == []
