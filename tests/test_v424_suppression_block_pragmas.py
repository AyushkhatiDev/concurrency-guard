"""Regression tests for scoped rule block suppressions (# cg:ignore-start[...])."""

from __future__ import annotations

from pathlib import Path

from concurrency_guard.scanner.ast_rules import scan_file
from concurrency_guard.scanner.suppression import SuppressionFilter


def test_scoped_block_suppression_only_suppresses_declared_rules(tmp_path: Path) -> None:
    target = tmp_path / "svc.py"
    target.write_text(
        "import time\n"
        "from sqlalchemy import select\n"
        "# cg:ignore-start[CG-025]\n"
        "async def run(db, uid: int):\n"
        "    time.sleep(0.1)\n"
        "    res = await db.execute(select(Wallet).where(Wallet.id == uid))\n"
        "    w = res.scalar_one()\n"
        "    w.balance -= 5\n"
        "    await db.commit()\n"
        "# cg:ignore-end[CG-025]\n",
        encoding="utf-8",
    )
    filt = SuppressionFilter()
    findings = scan_file(target, suppression_filter=filt)
    ids = {f.rule_id for f in findings}
    assert "CG-025" not in ids
    assert "CG-001" in ids
