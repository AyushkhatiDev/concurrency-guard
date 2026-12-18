"""Mutable dispatch, iteration and callback controls."""
from textwrap import dedent, indent

from concurrency_guard.config import CGuardConfig
from concurrency_guard.scanner.ast_rules import scan_source_code


def findings(body: str, review: bool = False) -> set[str]:
    code = "import asyncio, functools\nasync def job(flag, key):\n" + indent(dedent(body), "    ")
    return {f.rule_id for f in scan_source_code(code, config=CGuardConfig(review_dispatch=review))}


def test_empty_for() -> None:
    assert findings("""
        for item in []: asyncio.run(work())
        """) == set()


def test_empty_nested() -> None:
    assert findings("""
        [asyncio.run(work()) for k in things for x in ()]
        """) == set()


def test_empty_else() -> None:
    assert findings("""
        for item in {}: pass
        else: asyncio.run(work())
        """) == {'CG-037'}


def test_empty_exit() -> None:
    assert findings("""
        for item in "": pass
        else: return
        asyncio.create_task(work())
        """) == set()


def test_insert() -> None:
    assert findings("""
        d={}
        d["go"]=asyncio.run
        d["go"](work())
        """) == {'CG-037'}
