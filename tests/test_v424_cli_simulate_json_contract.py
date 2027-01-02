"""End-to-end tests for cguard simulate --json schema output."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from concurrency_guard.cli import app


def test_cli_simulate_json_outputs_interleaving_traces(tmp_path: Path) -> None:
    src = tmp_path / "wallet.py"
    src.write_text(
        "from sqlalchemy import select\n"
        "async def debit(db, uid: int):\n"
        "    res = await db.execute(select(Wallet).where(Wallet.id == uid))\n"
        "    w = res.scalar_one()\n"
        "    w.balance -= 10\n"
        "    await db.commit()\n",
        encoding="utf-8",
    )
    res = CliRunner().invoke(app, ["simulate", str(src), "--format", "json"])
    assert res.exit_code == 0, res.output
    data = json.loads(res.stdout)
    assert len(data["traces"]) >= 1
    assert data["traces"][0]["rule_id"] == "CG-001"
    assert len(data["traces"][0]["timeline"]) >= 2
