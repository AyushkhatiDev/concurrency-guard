"""Regression tests for ProjectSymbolGraph local Pass 3 scoping and deadlock graph order."""

from __future__ import annotations

import ast
from pathlib import Path

from concurrency_guard.deadlock_graph import project_deadlocks
from concurrency_guard.project_graph import ProjectSymbolGraph


def test_project_graph_does_not_propagate_nested_inner_helper_returns(tmp_path: Path) -> None:
    repo_file = tmp_path / "repo.py"
    repo_file.write_text(
        "from sqlalchemy import select\n"
        "async def get_unlocked(db, uid: int):\n"
        "    res = await db.execute(select(Wallet).where(Wallet.id == uid))\n"
        "    return res.scalar_one()\n",
        encoding="utf-8",
    )
    svc_file = tmp_path / "svc.py"
    svc_file.write_text(
        "from repo import get_unlocked\n"
        "async def outer_safe(db, uid: int):\n"
        "    async def unused_inner():\n"
        "        return await get_unlocked(db, uid)\n"
        "    return {'ok': True}\n",
        encoding="utf-8",
    )
    graph = ProjectSymbolGraph.build([repo_file, svc_file], roots=[tmp_path])
    outer_summary = graph.file_summaries[svc_file.resolve()]["outer_safe"]
    assert outer_summary.returns_unlocked_entity is False


def test_project_deadlocks_handles_nested_and_repeated_context_locks(tmp_path: Path) -> None:
    mod_a = tmp_path / "a.py"
    mod_a.write_text(
        "import asyncio\nlock_a = asyncio.Lock()\nlock_b = asyncio.Lock()\n"
        "async def f1():\n"
        "    async with lock_a:\n"
        "        async with lock_b:\n"
        "            pass\n",
        encoding="utf-8",
    )
    mod_b = tmp_path / "b.py"
    mod_b.write_text(
        "from a import lock_a, lock_b\n"
        "async def f2():\n"
        "    async with lock_b:\n"
        "        async with lock_a:\n"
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
