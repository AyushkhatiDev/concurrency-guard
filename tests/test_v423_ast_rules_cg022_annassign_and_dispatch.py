"""Regression tests for AnnAssign mutations in CG-022 and dynamic dispatch analysis."""

from __future__ import annotations

from concurrency_guard.config import CGuardConfig
from concurrency_guard.scanner.ast_rules import scan_source_code


def test_cg022_flags_premature_dispatch_with_annassign_mutation() -> None:
    source = """
async def finalize(db, order, notify):
    order.status: str = "paid"
    notify.delay(order.id)
    await db.commit()
"""
    findings = scan_source_code(source, "orders.py")
    assert any(f.rule_id == "CG-022" and f.function_name == "finalize" for f in findings)


def test_review_dispatch_triggers_on_annotated_assignment() -> None:
    source = """
import asyncio

async def work() -> None:
    pass

async def safe() -> None:
    pass

async def dispatch_job(key: str) -> None:
    table = {"a": asyncio.run, "b": safe}
    chosen: object = table[key]
    return chosen(work())
"""
    cfg = CGuardConfig(review_dispatch=True)
    findings = scan_source_code(source, "dispatch.py", config=cfg)
    assert any(f.rule_id == "CG-038" and f.function_name == "dispatch_job" for f in findings)
