"""Regression tests for v4.20.0 dispatch analyzer hardening."""
from __future__ import annotations

from pathlib import Path

from concurrency_guard.config import CGuardConfig
from concurrency_guard.scanner.ast_rules import scan_file


def test_dispatch_narrows_boolop_disjunctions_accurately(tmp_path: Path) -> None:
    """BoolOp Or conditions restrict the selector to the union of branch literals."""
    target = tmp_path / "boolop_or.py"
    target.write_text(
        "import asyncio\n\n"
        "async def work():\n"
        "    return 1\n\n"
        "def noop(x):\n"
        "    return x\n\n"
        "async def dispatch_safe(mode: str):\n"
        "    table = {'fast': noop, 'safe': noop, 'run': asyncio.run}\n"
        "    if mode == 'fast' or mode == 'safe':\n"
        "        return table[mode](work())\n",
        encoding="utf-8",
    )

    findings = [f for f in scan_file(target) if f.rule_id in {"CG-037", "CG-038"}]
    assert findings == []


def test_dispatch_resolves_upper_string_method_and_int_enum(tmp_path: Path) -> None:
    """review_dispatch supports .upper() string keys and enum.IntEnum constants."""
    target = tmp_path / "upper_and_int_enum.py"
    target.write_text(
        "import asyncio\n"
        "from enum import IntEnum\n\n"
        "class Mode(IntEnum):\n"
        "    ASYNC_RUN = 1\n\n"
        "async def work():\n"
        "    return 1\n\n"
        "def noop(coro):\n"
        "    return coro\n\n"
        "async def run_upper(cmd: str):\n"
        "    normalized = 'run'.upper()\n"
        "    runners = {'RUN': asyncio.run, 'NOOP': noop}\n"
        "    return runners[normalized](work())\n\n"
        "async def run_enum():\n"
        "    table = {1: asyncio.run, 2: noop}\n"
        "    return table[Mode.ASYNC_RUN](work())\n",
        encoding="utf-8",
    )

    cfg = CGuardConfig(review_dispatch=True)
    findings = [f for f in scan_file(target, config=cfg) if f.rule_id in {"CG-037", "CG-038"}]
    lines = {f.lineno for f in findings}
    assert any(line >= 14 for line in lines)


def test_dispatch_seeds_annotated_and_optional_literal_parameters(tmp_path: Path) -> None:
    """review_dispatch unwraps Annotated[Literal[...], ...] and Optional[Literal[...]]."""
    target = tmp_path / "seeded_literals.py"
    target.write_text(
        "import asyncio\n"
        "from typing import Annotated, Literal, Optional\n\n"
        "async def work():\n"
        "    return 1\n\n"
        "def safe(coro):\n"
        "    return coro\n\n"
        "async def endpoint(mode: Annotated[Optional[Literal['run', 'safe']], 'meta']):\n"
        "    runners = {'run': asyncio.run, 'safe': safe}\n"
        "    fn = runners.get(mode, safe)\n"
        "    return fn(work())\n",
        encoding="utf-8",
    )

    findings = [f for f in scan_file(target, config=CGuardConfig(review_dispatch=True))]
    assert any(f.rule_id in {"CG-037", "CG-038"} for f in findings)


def test_dispatch_applies_finally_block_table_clear(tmp_path: Path) -> None:
    """finally-block clears invalidate table mappings across post-try statements."""
    target = tmp_path / "try_finally_table.py"
    target.write_text(
        "import asyncio\n\n"
        "async def work():\n"
        "    return 1\n\n"
        "def noop(coro):\n"
        "    return coro\n\n"
        "async def handler(flag: bool):\n"
        "    runners = {'a': asyncio.run}\n"
        "    try:\n"
        "        if flag:\n"
        "            raise ValueError('x')\n"
        "    finally:\n"
        "        runners.clear()\n"
        "        runners['a'] = noop\n"
        "    return runners['a'](work())\n",
        encoding="utf-8",
    )

    findings = [f for f in scan_file(target) if f.rule_id in {"CG-037", "CG-038"}]
    assert findings == []


def test_dispatch_supports_dict_fromkeys_table_construction(tmp_path: Path) -> None:
    """dict.fromkeys([...], asyncio.run) builds a tracked literal dispatch table."""
    target = tmp_path / "fromkeys_table.py"
    target.write_text(
        "import asyncio\n\n"
        "async def work():\n"
        "    return 1\n\n"
        "async def handler():\n"
        "    runners = dict.fromkeys(['fast', 'slow'], asyncio.run)\n"
        "    return runners['fast'](work())\n",
        encoding="utf-8",
    )

    findings = [f for f in scan_file(target) if f.rule_id == "CG-037"]
    assert len(findings) == 1
