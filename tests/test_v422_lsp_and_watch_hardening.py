"""Regression tests for deterministic LSP CodeActions and watch auto-fix rescanning."""

from __future__ import annotations

import io
from pathlib import Path

from concurrency_guard.lsp import create_test_server, generate_code_actions
from concurrency_guard.watch import watch_project


def test_lsp_generate_code_actions_sorts_rules_and_ignores_bad_notifications() -> None:
    code = (
        "import time\n"
        "from sqlalchemy import select\n"
        "async def run(db, uid: int) -> None:\n"
        "    time.sleep(0.1)\n"
        "    res = await db.execute(select(Wallet).where(Wallet.id == uid))\n"
        "    w = res.scalar_one()\n"
        "    w.balance -= 10\n"
        "    await db.commit()\n"
    )
    diags = [
        {"code": "CG-025", "source": "ConcurrencyGuard", "range": {"start": {"line": 3}, "end": {"line": 3}}},
        {"code": "CG-001", "source": "ConcurrencyGuard", "range": {"start": {"line": 4}, "end": {"line": 4}}},
    ]
    actions = generate_code_actions("file:///app.py", code, diags, {"start": {"line": 0}, "end": {"line": 7}})
    assert [a["title"] for a in actions] == [
        "ConcurrencyGuard: Auto-fix CG-001 with LibCST",
        "ConcurrencyGuard: Auto-fix CG-025 with LibCST",
    ]

    server, _reader, _writer = create_test_server()
    server.handle_message({"jsonrpc": "2.0", "method": "textDocument/didOpen", "params": {"textDocument": {"uri": ""}}})
    server.handle_message({"jsonrpc": "2.0", "method": "textDocument/didChange", "params": {"textDocument": {"uri": "file:///x.py"}, "contentChanges": []}})


def test_watch_project_auto_fix_rescans_fixed_files(tmp_path: Path) -> None:
    target = tmp_path / "slow.py"
    target.write_text("import time\nasync def slow() -> None:\n    time.sleep(0.1)\n", encoding="utf-8")

    stream = io.StringIO()
    results = watch_project(tmp_path, once=True, auto_fix=True, output_stream=stream, colorize=False)
    assert len(results) == 1
    assert [f for f in results[0].findings if f.rule_id == "CG-025"] == []
    assert "await asyncio.sleep(0.1)" in target.read_text(encoding="utf-8")
