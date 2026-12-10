"""End-to-end verification for each supported source transformation."""
from __future__ import annotations

import ast
from collections import Counter

import libcst
import pytest

from concurrency_guard.patcher.cst_fixer import apply_all_fixes
from concurrency_guard.scanner.ast_rules import scan_source_code

CASES = {
    "CG-001": """async def withdraw(db, user_id, amount):
    stmt = select(Wallet).where(Wallet.user_id == user_id)
    wallet = await db.scalar(stmt)
    wallet.balance -= amount
    await db.commit()
""",
    "CG-004": """from fastapi import FastAPI, Depends
from sqlalchemy import select

app = FastAPI()

@app.post("/users/register")
async def register(email: str, db: AsyncSession = Depends(get_db), idempotency_key: str = Header(...)):
    stmt = select(User).where(User.email == email)
    existing = await db.scalar(stmt)
    if existing:
        raise HTTPException(status_code=400, detail="User exists")
    user = User(email=email)
    db.add(user)
    await db.commit()
""",
    "CG-006": """cache = {}
async def update(key, value):
    cache[key] = value
""",
    "CG-007": """shared = []
def add(x):
    shared.append(x)
thread = threading.Thread(target=add)
""",
    "CG-009": """def write_report(contents):
    # Keep the developer's file comment.
    with open("report.txt", "w") as handle:
        handle.write(contents)

thread = threading.Thread(target=write_report)
""",
    "CG-016": """from django.db import transaction

def checkout(user_id, amount):
    with transaction.atomic():
        # Preserve the checkout implementation comment.
        user = User.objects.get(id=user_id)
        account = user
        account.balance -= amount
        account.save()
""",
    "CG-017": """def deduct(user_id: int, amount: float):
    wallet = Wallet.objects.get(id=user_id)
    wallet.balance -= amount
    wallet.save()
""",
    "CG-022": """from django.db import transaction

def place_order(order_id):
    with transaction.atomic():
        order = Order.objects.select_for_update().get(id=order_id)
        order.status = "placed"
        order.save()
        send_confirmation.delay(order.id)
""",
    "CG-025": """import time
async def run():
    time.sleep(1)
""",
    "CG-033": """import asyncio
async def run():
    try:
        await work()
    except BaseException:
        pass
""",
}


@pytest.mark.parametrize(("rule", "snippet"), CASES.items())
def test_round_trip(rule: str, snippet: str) -> None:
    start = "# Preserve  this spacing.\n"
    end = "\n# Preserve the trailing comment.\n"
    code = start + snippet + end
    before = Counter((f.rule_id, f.function_name, f.message) for f in scan_source_code(code))
    assert any(key[0] == rule for key in before)
    result = apply_all_fixes(code, rules={rule})
    ast.parse(result)
    libcst.parse_module(result)
    after = Counter((f.rule_id, f.function_name, f.message) for f in scan_source_code(result))
    assert not any(key[0] == rule for key in after)
    assert not (after - before)
    assert start in result and result.endswith(end)
    assert apply_all_fixes(result, rules={rule}) == result


def test_integrity_guard_respects_application_exception() -> None:
    code = 'class IntegrityError(Exception): pass\n' + CASES["CG-004"]
    assert any(f.rule_id == "CG-004" for f in scan_source_code(code))
    assert apply_all_fixes(code, rules={"CG-004"}) == code


def test_file_lock_respects_application_binding() -> None:
    code = 'FileLock = custom_factory\n' + CASES["CG-009"]
    assert any(f.rule_id == "CG-009" for f in scan_source_code(code))
    assert apply_all_fixes(code, rules={"CG-009"}) == code


def test_module_lock_respects_user_lock_name() -> None:
    code = '_cguard_async_lock = None\n' + CASES["CG-006"]
    assert any(f.rule_id == "CG-006" for f in scan_source_code(code))
    assert apply_all_fixes(code, rules={"CG-006"}) == code


def test_deferred_dispatch_respects_transaction_shadowing() -> None:
    code = 'def other(transaction): return transaction\n' + CASES["CG-022"]
    assert any(f.rule_id == "CG-022" for f in scan_source_code(code))
    assert apply_all_fixes(code, rules={"CG-022"}) == code


def test_deferred_dispatch_imports_transaction_for_atomic_only() -> None:
    code = CASES["CG-022"].replace("from django.db import transaction", "from django.db.transaction import atomic").replace("with transaction.atomic()", "with atomic()")
    patched = apply_all_fixes(code, rules={"CG-022"})
    if "transaction.on_commit" in patched:
        assert "from django.db import transaction" in patched


def test_deferred_dispatch_preserves_argument_evaluation_time() -> None:
    code = CASES["CG-022"].replace("delay(order.id)", "delay(reserve_id())")
    assert any(f.rule_id == "CG-022" for f in scan_source_code(code))
    assert apply_all_fixes(code, rules={"CG-022"}) == code


def test_multiple_file_targets_require_separate_lock_selection() -> None:
    code = CASES["CG-009"].replace('as handle:', 'as handle, open("second.txt", "w") as second:')
    assert any(f.rule_id == "CG-009" for f in scan_source_code(code))
    assert apply_all_fixes(code, rules={"CG-009"}) == code


def test_patch_validation_uses_target_future_flags() -> None:
    from concurrency_guard.patcher.diff_utils import validate_patch_syntax

    assert not validate_patch_syntax("def f(x: (y := 1)): pass\nfrom __future__ import annotations")


def test_form_feed_before_target_keeps_row_lock_line() -> None:
    code = "# comment\fcontinued\n" + CASES["CG-016"]
    assert "select_for_update()" in apply_all_fixes(code, rules={"CG-016"})
