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


@pytest.mark.parametrize(("body", "expected"), [
    ('if key=="stay": {"go":asyncio.run}[key](work())', ''),
    ('if key=="stay": {"go":asyncio.run}.get(key)(work())', ''),
    ('key=1\n{"go":asyncio.run}[key](work())', ''),
    ('key=None\n{"go":asyncio.run}[key](work())', ''),
    ('key=True\n{"go":asyncio.run}[key](work())', ''),
    ('{"go":safe, "go":asyncio.run}[key](work())', 'CG-037'),
    ('{"go":asyncio.run, "go":safe}[key](work())', ''),
    ('{"go":asyncio.run, "also":asyncio.run}[input()](work())', 'CG-037'),
    ('if key=="go":\n    key="stay"\n    {"go":asyncio.run}[key](work())', ''),
])
def test_lookup(body: str, expected: str) -> None:
    assert rules(body) == ({expected} if expected else set())


@pytest.mark.parametrize(("body", "expected"), [
    ('routes={"go":asyncio.run,"stay":safe}\nif key=="go": routes[key](work())', 'CG-037'),
    ('routes={"go":asyncio.run,"stay":safe}\nif key=="stay": routes[key](work())', ''),
    ('routes={"go":asyncio.run,"stay":safe}\nroutes.get("go")(work())', 'CG-037'),
    ('routes={"go":asyncio.run,"stay":safe}\nroutes.get("stay")(work())', ''),
    ('routes={"go":asyncio.run,"stay":safe}\nroutes.get("other",asyncio.run)(work())', 'CG-037'),
    ('routes={"go":asyncio.run,"stay":safe}\nroutes.get(key, safe)(work())', ''),
    ('routes={"go":asyncio.run,"stay":safe}\nroutes["go"]=safe\nroutes["go"](work())', ''),
    ('routes={"go":asyncio.run,"stay":safe}\nmodify(routes)\nroutes["go"](work())', ''),
])
def test_saved(body: str, expected: str) -> None:
    assert rules(body) == ({expected} if expected else set())


@pytest.mark.parametrize(("body", "expected"), [
    ('[asyncio.run(work()) for item in {}]', ''),
    ('[asyncio.run(work()) for item in ""]', ''),
    ('[asyncio.run(work()) for item in b""]', ''),
    ('[asyncio.run(work()) for item in []]', ''),
    ('[asyncio.run(work()) for item in ()]', ''),
])
def test_empty(body: str, expected: str) -> None:
    assert rules(body) == ({expected} if expected else set())


@pytest.mark.skipif(sys.version_info < (3, 10), reason="match requires Python 3.10")
@pytest.mark.parametrize(("pattern", "expected"), [
    ('"run"', True), ('"run" if flag', True), ('"sleep"', False), ('"run" | "sleep"', False),
])
def test_match(pattern: str, expected: bool) -> None:
    body = f"match key:\n    case {pattern}: getattr(asyncio, key)(work())"
    assert ("CG-037" in rules(body)) == expected


@pytest.mark.parametrize("body", [
    '{"go":asyncio.run, "stop":safe}[key](work())',
    'routes={"go":asyncio.run, "stay":safe}\nroutes.get(key)(work())',
    'launch = asyncio.create_task if flag else safe\nlaunch(work())',
    'if flag:\n    start=asyncio.run\nelse:\n    start=safe\nstart(work())',
    '[safe, asyncio.run][key](work())',
    'getattr(asyncio, "run" if flag else "sleep")(work())',
])
def test_advisory(body: str) -> None:
    assert rules(body) == set()
    assert rules(body, True) == {"CG-038"}


@pytest.mark.parametrize("depth", [1, 2, 3, 4])
def test_forward(depth: int) -> None:
    helpers = 'def pick0(x): return getattr(asyncio, x)\n'
    for n in range(1, depth):
        helpers += f'def pick{n}(x): return pick{n-1}(x=x)\n'
    result = rules(f'pick{depth-1}("run")(work())', helpers=helpers)
    assert result == ({"CG-037"} if depth <= 3 else set())


@pytest.mark.parametrize("value", ["sleep", "run"])
def test_walrus_rebind(value: str) -> None:
    code = f'if key == "run":\n    (key := "{value}")\n    getattr(asyncio, key)(work())'
    assert ("CG-037" in rules(code)) == (value == "run")


@pytest.mark.parametrize(("key", "action", "expected"), [
    ("CancelledError", "pass", True), ("CancelledError", "raise", False), ("TimeoutError", "pass", False),
])
def test_guarded_cancellation(key: str, action: str, expected: bool) -> None:
    source = f"""import asyncio
async def job(key):
    if key == "{key}":
        try: await work()
        except getattr(asyncio,key): {action}
"""
    assert any(f.rule_id == "CG-033" for f in scan_source_code(source)) == expected


@pytest.mark.parametrize(("method", "statement", "rule"), [
    ("gather", "await getattr(asyncio, key)(read(db), write(db))", "CG-031"),
    ("create_task", "getattr(asyncio, key)(read(db))", "CG-034"),
    ("create_task", "getattr(asyncio, key)(read(db))", "CG-026"),
    ("shield", "c = work(); await getattr(asyncio, key)(c); await c", "CG-036"),
])
def test_context_resolution(method: str, statement: str, rule: str) -> None:
    source = f"""import asyncio
async def work(): pass
async def job(key):
    if key == "{method}":
        async with AsyncSession() as db:
            {statement}
"""
    assert rule in {f.rule_id for f in scan_source_code(source)}


def test_saved_helper_result() -> None:
    assert rules('start = choose("run")\nstart(work())',
                 helpers='def choose(k): return getattr(asyncio, k)') == {"CG-037"}


def test_branch_budget(caplog: pytest.LogCaptureFixture) -> None:
    body = 'if flag: pass\n' * 65 + 'getattr(asyncio,key)(work())'
    assert not rules(body)
    assert "Partial dispatch analysis" in caplog.text


@pytest.mark.parametrize("field", ['f"{key}_task"', 'key + "_task"'])
def test_dynamic_fragments(field: str) -> None:
    assert rules(f'if key == "create": getattr(asyncio, {field})(work())') == {"CG-026"}


@pytest.mark.parametrize("template", ["False and {}", "True or {}", "{} if False else None"])
def test_dead_review(template: str) -> None:
    assert not rules(template.format('{"go":asyncio.run, "stay":safe}[key](work())'), True)
