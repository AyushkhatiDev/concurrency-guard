"""Regression tests for CG-002 FastAPI header subscript and param idempotency sanitizers."""

from __future__ import annotations

from concurrency_guard.scanner.ast_rules import scan_source_code


def test_cg002_recognizes_request_headers_and_idempotency_parameter() -> None:
    unsafe = """
from fastapi import FastAPI
app = FastAPI()

@app.post("/pay")
async def pay_unsafe(db, payload):
    db.add(payload)
    await db.commit()
"""
    safe = """
from fastapi import FastAPI, Header
app = FastAPI()

@app.post("/pay")
async def pay_safe(db, request, payload):
    key = request.headers["Idempotency-Key"]
    db.add(payload)
    await db.commit()
    return key
"""
    assert any(f.rule_id == "CG-002" for f in scan_source_code(unsafe, "r1.py"))
    assert [f for f in scan_source_code(safe, "r2.py") if f.rule_id == "CG-002"] == []
