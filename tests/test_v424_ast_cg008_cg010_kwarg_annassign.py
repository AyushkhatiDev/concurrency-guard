"""Regression tests for CG-010 file= kwarg detection and CG-008 AnnAssign reads."""

from __future__ import annotations

from concurrency_guard.scanner.ast_rules import scan_source_code


def test_cg010_and_cg008_detect_file_kwarg_and_annassign_reads() -> None:
    source = """
async def dump_and_count(state):
    with open(file="/tmp/cguard_kwarg.log", mode="w") as fh:
        fh.write("ok")
    cur: int = state.count
    await __import__("asyncio").sleep(0)
    state.count = cur + 1
"""
    findings = scan_source_code(source, "svc.py")
    ids = {f.rule_id for f in findings}
    assert "CG-010" in ids
    assert "CG-008" in ids
