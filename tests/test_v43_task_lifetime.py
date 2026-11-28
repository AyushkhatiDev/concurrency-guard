import json
from pathlib import Path
from textwrap import indent

import pytest
from typer.testing import CliRunner

from concurrency_guard.cli import app
from concurrency_guard.lsp import _uri_to_filepath, diagnostic_to_dict, finding_to_diagnostic
from concurrency_guard.scanner.ast_rules import scan_source_code


@pytest.mark.parametrize(("body", "unsafe"), [
    ("async with factory() as db:\n    alias = db\n    asyncio.create_task(work(alias))", True),
    ("async with factory() as db:\n    task = asyncio.create_task(work(db))\n    if flag:\n        await task", True),
    ("async with factory() as db:\n    task = asyncio.create_task(work(db))\n    if flag:\n        await task\n    else:\n        await task", False),
    ("async with factory() as db:\n    async with asyncio.TaskGroup() as group:\n        group.create_task(work(db))", False),
    ("async with asyncio.TaskGroup() as group:\n    async with factory() as db:\n        group.create_task(work(db))", True),
    ("async with factory() as db, asyncio.TaskGroup() as group:\n    group.create_task(work(db))", False),
    ("async with asyncio.TaskGroup() as group, factory() as db:\n    group.create_task(work(db))", True),
])
def test_task_session_lifetime(body: str, unsafe: bool) -> None:
    source = "factory = async_sessionmaker(engine)\nasync def run(flag):\n" + indent(body, "    ")
    findings = [f for f in scan_source_code(source) if f.rule_id == "CG-034"]
    assert len(findings) == int(unsafe)
    if unsafe:
        assert [step.message for step in findings[0].evidence] == [
            "Session origin", "Task launch", "Session scope ends",
        ]


def test_lifetime_reports_and_unicode_editor_path(tmp_path: Path) -> None:
    path = tmp_path / "task scope.py"
    source = '''async def run():
    async with AsyncSession() as db:
        note = "🌱"; asyncio.create_task(work(db))
'''
    path.write_text(source)
    uri = path.as_uri()
    assert _uri_to_filepath(uri) == str(path)
    finding, = [f for f in scan_source_code(source, filename=str(path)) if f.rule_id == "CG-034"]
    diagnostic = diagnostic_to_dict(finding_to_diagnostic(finding, source.splitlines(), uri))
    assert diagnostic["range"]["start"] == diagnostic["range"]["end"] == {"line": 2, "character": 21}
    assert all(x["location"]["uri"] == uri for x in diagnostic["relatedInformation"])
    runner = CliRunner()
    args = ["scan", str(path), "--no-cache", "--select-rule", "CG-034", "--format"]
    result = runner.invoke(app, [*args, "json"])
    assert len(json.loads(result.stdout)["findings"][0]["evidence"]) == 3
    result = runner.invoke(app, [*args, "sarif"])
    flow = json.loads(result.stdout)["runs"][0]["results"][0]["codeFlows"][0]
    assert len(flow["threadFlows"][0]["locations"]) == 3


@pytest.mark.parametrize(("cleanup", "reported"), [
    ("try:\n    await cleanup()\nexcept ValueError:\n    raise\nraise", True),
    ("try:\n    await cleanup()\nfinally:\n    raise", False),
    ("try:\n    raise\nfinally:\n    return", True),
])
def test_cancellation_nested_handlers(cleanup: str, reported: bool) -> None:
    source = "async def run():\n    try: await work()\n    except asyncio.CancelledError:\n" + indent(cleanup, "        ")
    findings = [f for f in scan_source_code(source) if f.rule_id == "CG-033"]
    assert bool(findings) == reported


@pytest.mark.parametrize(("body", "expected"), [
    ("task = asyncio.create_task(work(db))\nresult = await task", False),
    ("task = asyncio.create_task(work(db))\nreturn await task", False),
    ("if False:\n    asyncio.create_task(work(db))", False),
    ("async with db as alias:\n    pass\nasyncio.create_task(work(db))", True),
    ("async with asyncio.TaskGroup() as group:\n    group = other\n    group.create_task(work(db))", False),
])
def test_task_scope_precision(body: str, expected: bool) -> None:
    source = "async def run():\n    async with AsyncSession() as db:\n" + indent(body, "        ")
    assert any(f.rule_id == "CG-034" for f in scan_source_code(source)) == expected
