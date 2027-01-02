"""Regression tests for CG-024 network I/O inside transaction and CG-025 blocking urlopen."""

from __future__ import annotations

from concurrency_guard.scanner.ast_rules import scan_source_code


def test_cg024_and_cg025_detect_tx_network_io_and_blocking_urlopen() -> None:
    source = """
import asyncio
import urllib.request

async def charge_tx(session):
    async with session.begin():
        urllib.request.urlopen("https://api.example.com/pay")

async def offload_ok():
    await asyncio.to_thread(urllib.request.urlopen, "https://api.example.com/ok")
"""
    bad = scan_source_code(source, "tx.py")
    assert {f.rule_id for f in bad if f.function_name == "charge_tx"} >= {"CG-024", "CG-025"}
    assert [f for f in bad if f.function_name == "offload_ok"] == []
