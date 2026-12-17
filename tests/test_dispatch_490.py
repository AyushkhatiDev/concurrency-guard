"""Path and dispatch accuracy regression matrix."""
from __future__ import annotations

import sys
from textwrap import indent

import pytest

from concurrency_guard.config import CGuardConfig
from concurrency_guard.scanner.ast_rules import scan_source_code


def rules(body: str, review: bool = False, helpers: str = "") -> set[str]:
    code = "import asyncio\n" + helpers + "\nasync def job(key, flag):\n" + indent(body, "    ")
    cfg = CGuardConfig(review_dispatch=review)
    return {f.rule_id for f in scan_source_code(code, config=cfg) if f.rule_id in {
        "CG-026", "CG-037", "CG-038", "CG-039",
    }}


@pytest.mark.parametrize(("body", "expected"), [
    ('if key == "run": getattr(asyncio, key)(work())', 'CG-037'),
    ('if "run" == key: getattr(asyncio, key)(work())', 'CG-037'),
    ('if not key != "run": getattr(asyncio, key)(work())', 'CG-037'),
    ('if key == "run" and flag: getattr(asyncio, key)(work())', 'CG-037'),
    ('if flag and key == "run": getattr(asyncio, key)(work())', 'CG-037'),
    ('if key in ("run",): getattr(asyncio, key)(work())', 'CG-037'),
    ('if flag or key == "run": getattr(asyncio, key)(work())', ''),
    ('if key != "run": getattr(asyncio, key)(work())', ''),
    ('if key == "sleep": getattr(asyncio, key)(work())', ''),
    ('if key in ("run", "sleep"): getattr(asyncio, key)(work())', ''),
])
def test_guard(body: str, expected: str) -> None:
    assert rules(body) == ({expected} if expected else set())


@pytest.mark.parametrize(("body", "expected"), [
    ('if key != "run": return\ngetattr(asyncio, key)(work())', 'CG-037'),
    ('if key != "run": raise ValueError\ngetattr(asyncio, key)(work())', 'CG-037'),
    ('if key != "run": return None\ngetattr(asyncio, key)(work())', 'CG-037'),
    ('if key == "run": return\ngetattr(asyncio, key)(work())', ''),
    ('if key == "go": return\n{"go":asyncio.run}[key](work())', ''),
])
def test_exit(body: str, expected: str) -> None:
    assert rules(body) == ({expected} if expected else set())
