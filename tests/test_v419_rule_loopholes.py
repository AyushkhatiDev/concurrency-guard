"""Regression tests for v4.19.0 AST rule, CFG, and taint-tracker loophole fixes."""

from __future__ import annotations

import sys

import pytest

from concurrency_guard.scanner.ast_rules import scan_source_code


def test_cg003_detects_comprehension_and_while_loop_queries() -> None:
    code_comp = """
async def load_all(db, keys):
    return [await db.get(Item, k) for k in keys]
"""
    assert any(f.rule_id == "CG-003" for f in scan_source_code(code_comp))

    code_while = """
async def poll(db):
    while cond:
        row = await db.scalar(select(Item))
        if not row:
            break
"""
    assert any(f.rule_id == "CG-003" for f in scan_source_code(code_while))


def test_cg002_request_headers_sanitizer_and_sync_post_route() -> None:
    safe_code = """
@app.post("/pay")
async def pay(request: Request, db: AsyncSession):
    idem = request.headers.get("Idempotency-Key")
    db.add(Payment(key=idem))
    await db.commit()
"""
    assert not any(f.rule_id == "CG-002" for f in scan_source_code(safe_code))

    sync_vuln = """
@router.post("/pay")
def pay_sync(db: Session):
    db.add(Payment())
    db.commit()
"""
    assert any(f.rule_id == "CG-002" for f in scan_source_code(sync_vuln))


def test_cg004_flush_integrity_error_and_on_conflict_sanitizers() -> None:
    flush_safe = """
async def create_item(db, name: str):
    existing = await db.scalar(select(Item).where(Item.name == name))
    if not existing:
        try:
            db.add(Item(name=name))
            await db.flush()
        except IntegrityError:
            await db.rollback()
    await db.commit()
"""
    assert not any(f.rule_id == "CG-004" for f in scan_source_code(flush_safe))

    upsert_safe = """
async def upsert_item(db, name: str):
    existing = await db.scalar(select(Item).where(Item.name == name))
    if not existing:
        stmt = insert(Item).values(name=name).on_conflict_do_nothing()
        db.add(Item(name=name))
        await db.commit()
"""
    assert not any(f.rule_id == "CG-004" for f in scan_source_code(upsert_safe))


def test_cg001_rebinding_order_and_loop_entity_targets() -> None:
    rebind_code = """
async def transfer(db, uid1: int, uid2: int):
    w = await db.get(Wallet, uid1)
    w.balance -= 10
    w = await db.scalar(select(Wallet).where(Wallet.id == uid2).with_for_update())
    w.balance += 10
    await db.commit()
"""
    findings = [f for f in scan_source_code(rebind_code) if f.rule_id == "CG-001"]
    assert len(findings) == 1
    assert findings[0].lineno == 3

    loop_code = """
async def bulk_credit(db):
    wallets = (await db.scalars(select(Wallet))).all()
    for w in wallets:
        w.balance += 10
    await db.commit()
"""
    assert any(f.rule_id == "CG-001" for f in scan_source_code(loop_code))


def test_with_block_rules_ignore_nested_helper_definitions() -> None:
    code = """
def outer(order_id: int):
    with item_lock:
        def helper():
            requests.get("https://example.com")
            yield 1
        pass

    with transaction.atomic():
        def make_callback():
            notify.delay(order_id)
        return make_callback
"""
    findings = scan_source_code(code)
    assert not any(f.rule_id in {"CG-020", "CG-021", "CG-022", "CG-024"} for f in findings)


def test_cg024_separate_transactions_and_http_session_var() -> None:
    safe_between_tx = """
async def two_phase(db):
    a = await db.scalar(select(Account).with_for_update())
    a.balance -= 5
    await db.commit()

    await httpx.AsyncClient().post("https://api.example.com/notify")

    b = await db.scalar(select(Account).with_for_update())
    b.balance += 5
    await db.commit()
"""
    assert not any(f.rule_id == "CG-024" for f in scan_source_code(safe_between_tx))

    vuln_session_var = """
def sync_charge(db):
    sess = requests.Session()
    with transaction.atomic():
        sess.post("https://api.stripe.com/v1/charges")
"""
    assert any(f.rule_id == "CG-024" for f in scan_source_code(vuln_session_var))


def test_cg022_arq_pool_enqueue_and_second_transaction_dispatch() -> None:
    arq_code = """
async def checkout(db, pool, order):
    db.add(order)
    await pool.enqueue_job("send_receipt", order.id)
    await db.commit()
"""
    assert any(f.rule_id == "CG-022" for f in scan_source_code(arq_code))

    multi_tx_code = """
async def multi(db, order_a, order_b):
    db.add(order_a)
    await db.commit()

    db.add(order_b)
    send_receipt.delay(order_b.id)
    await db.commit()
"""
    findings = [f for f in scan_source_code(multi_tx_code) if f.rule_id == "CG-022"]
    assert len(findings) == 1
    assert findings[0].lineno == 7


def test_cg019_typed_bg_tasks_and_session_factory_exemption() -> None:
    vuln = """
@app.post("/jobs")
async def run_job(bg: BackgroundTasks, db: AsyncSession):
    bg.add_task(process_item, db)
"""
    assert any(f.rule_id == "CG-019" for f in scan_source_code(vuln))

    safe_factory = """
@app.post("/jobs")
async def run_job(bg: BackgroundTasks, session_factory):
    bg.add_task(process_item, session_factory)
"""
    assert not any(f.rule_id == "CG-019" for f in scan_source_code(safe_factory))


def test_cg025_sync_httpx_and_os_system() -> None:
    vuln = """
import httpx
import os

async def fetch_and_run():
    httpx.get("https://example.com")
    os.system("echo hi")
"""
    findings = [f for f in scan_source_code(vuln) if f.rule_id == "CG-025"]
    assert len(findings) == 2

    safe = """
import httpx

async def fetch_async():
    async with httpx.AsyncClient() as client:
        await client.get("https://example.com")
"""
    assert not any(f.rule_id == "CG-025" for f in scan_source_code(safe))


def test_cg018_fstring_delete_and_cg027_exists_keyword_key() -> None:
    code = """
async def unlock_and_cache(redis, uid: int):
    redis.delete(f"lock:user:{uid}")
    if not await redis.exists(name="cache:key"):
        await redis.set(name="cache:key", value="1")
"""
    findings = scan_source_code(code)
    assert any(f.rule_id == "CG-018" for f in findings)
    assert any(f.rule_id == "CG-027" for f in findings)


@pytest.mark.skipif(sys.version_info < (3, 10), reason="match/case requires Python 3.10+")
def test_taint_tracker_dramatiq_shared_semaphore_and_cfg_match() -> None:
    code = """
import asyncio
import dramatiq

shared_cache = {}
sem = asyncio.Semaphore(1)

@dramatiq.actor
def handle_event(k: str):
    alias = shared_cache
    alias["last"] = k

async def safe_sem(k: str):
    async with sem:
        val = shared_cache.get(k, 0)
        await asyncio.sleep(0)
        shared_cache[k] = val + 1

async def partial_match(db, mode: str, uid: int):
    match mode:
        case "locked":
            w = await db.scalar(select(Wallet).where(Wallet.id == uid).with_for_update())
            w.balance -= 1
        case _:
            w = await db.scalar(select(Wallet).where(Wallet.id == uid))
            w.balance -= 1
    await db.commit()
"""
    findings = scan_source_code(code)
    assert any(f.rule_id == "CG-015" and f.function_name == "handle_event" for f in findings)
    assert not any(f.rule_id == "CG-030" and f.function_name == "safe_sem" for f in findings)
    assert any(f.rule_id == "CG-028" and f.function_name == "partial_match" for f in findings)
