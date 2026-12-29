"""Regression tests for v4.21 AST rule hardening (CG-019..CG-027)."""
from __future__ import annotations

from concurrency_guard.config import CGuardConfig
from concurrency_guard.scanner.ast_rules import scan_source_code


def test_cg020_and_cg021_respect_custom_lock_names() -> None:
    """CG-020 and CG-021 trigger when holding configured custom lock contexts."""
    code = (
        "import requests\n\n"
        "def run_io(custom_tx_guard):\n"
        "    with custom_tx_guard:\n"
        "        requests.get('https://example.com')\n\n"
        "def gen(custom_tx_guard):\n"
        "    with custom_tx_guard:\n"
        "        yield 1\n"
    )
    cfg = CGuardConfig(custom_lock_names=["custom_tx_guard"])
    findings = scan_source_code(code, filename="custom.py", config=cfg)
    rule_ids = {f.rule_id for f in findings}
    assert "CG-020" in rule_ids
    assert "CG-021" in rule_ids


def test_cg027_detects_aioredis_and_asyncredis_clients() -> None:
    """CG-027 recognizes aioredis/asyncredis factory receivers."""
    code = (
        "import aioredis\n\n"
        "async def cache_fill():\n"
        "    cache = aioredis.from_url('redis://localhost')\n"
        "    val = await cache.get('k')\n"
        "    if not val:\n"
        "        await cache.set('k', 'v')\n"
    )
    findings = [f for f in scan_source_code(code, filename="aior.py") if f.rule_id == "CG-027"]
    assert len(findings) == 1


def test_cg023_recognizes_with_for_update_kwarg_and_cg019_session_annotations() -> None:
    """CG-023 treats db.get(..., with_for_update=True) as guarded; CG-019 checks typed sessions."""
    safe_task = (
        "from celery import shared_task\n\n"
        "@shared_task(acks_late=True, max_retries=3)\n"
        "async def sync_wallet(db, uid: int):\n"
        "    row = await db.get(Wallet, uid, with_for_update=True)\n"
        "    row.balance += 1\n"
        "    await db.commit()\n"
    )
    assert [f for f in scan_source_code(safe_task, filename="task.py") if f.rule_id == "CG-023"] == []

    leaky_route = (
        "from fastapi import BackgroundTasks\n"
        "from sqlalchemy.ext.asyncio import AsyncSession\n\n"
        "def notify(tx):\n"
        "    pass\n\n"
        "async def endpoint(tasks: BackgroundTasks, tx: AsyncSession):\n"
        "    tasks.add_task(notify, tx)\n"
    )
    assert len([f for f in scan_source_code(leaky_route, filename="api.py") if f.rule_id == "CG-019"]) == 1
