"""Regression tests for CG-001 helper assignment mutations and config root forwarding."""

from __future__ import annotations

from pathlib import Path

from concurrency_guard.config import load_cguard_config
from concurrency_guard.scanner.ast_rules import scan_file, scan_source_code


def test_cg001_flags_assign_helper_mutation_without_lock() -> None:
    source = """
from sqlalchemy import select

def debit_account(account, amount):
    account.balance -= amount
    return account.balance

async def withdraw(db, user_id: int):
    result = await db.execute(select(Wallet).where(Wallet.id == user_id))
    wallet = result.scalar_one()
    new_bal = debit_account(wallet, 25)
    await db.commit()
    return new_bal
"""
    findings = scan_source_code(source, "app.py")
    assert any(f.rule_id == "CG-001" and f.function_name == "withdraw" for f in findings)


def test_cg001_flags_extended_mutating_method_discard() -> None:
    source = """
from sqlalchemy import select

async def remove_tag(db, user_id: int):
    result = await db.execute(select(Wallet).where(Wallet.id == user_id))
    wallet = result.scalar_one()
    wallet.tags.discard("vip")
    await db.commit()
"""
    findings = scan_source_code(source, "tags.py")
    assert any(f.rule_id == "CG-001" and f.function_name == "remove_tag" for f in findings)


def test_scan_file_forwards_config_source_root_for_per_file_ignores(tmp_path: Path) -> None:
    (tmp_path / ".cguard.toml").write_text(
        '[tool.cguard.per_file_ignores]\n"routes/legacy.py" = ["CG-025"]\n',
        encoding="utf-8",
    )
    routes = tmp_path / "routes"
    routes.mkdir()
    target = routes / "legacy.py"
    target.write_text("import time\nasync def slow():\n    time.sleep(0.1)\n", encoding="utf-8")

    config = load_cguard_config(start_path=tmp_path)
    findings = scan_file(target, config=config)
    assert [f for f in findings if f.rule_id == "CG-025"] == []
