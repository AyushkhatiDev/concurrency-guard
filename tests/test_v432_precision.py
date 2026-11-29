import json
from pathlib import Path
from textwrap import indent

import pytest
from typer.testing import CliRunner

from concurrency_guard.cli import app
from concurrency_guard.scanner.ast_rules import scan_file, scan_source_code


@pytest.mark.parametrize(("signature", "body", "expected"), [
    ("db", "await asyncio.gather(work(db), work(db))", False),
    ("db: AsyncSession", "await asyncio.gather(work(db), work(db))", True),
    ("db: AsyncSession", "await group.create_task(work(db))\nawait group.create_task(work(db))", False),
    ("db: AsyncSession", "group.create_task(work(db))\nawait group.create_task(work(db))", True),
    ("db: AsyncSession", "t = group.create_task(work(db))\nif flag:\n    await t\nawait group.create_task(work(db))", True),
    ("db: AsyncSession", "t = group.create_task(work(db))\nif flag:\n    await t\nelse:\n    await t\nawait group.create_task(work(db))", False),
    ("db: AsyncSession", "db = {}\nawait asyncio.gather(work(db), work(db))", False),
])
def test_session_evidence_and_task_overlap(signature: str, body: str, expected: bool) -> None:
    source = (f"async def run({signature}):\n    async with asyncio.TaskGroup() as group:\n"
              + indent(body, "        "))
    assert any(f.rule_id == "CG-031" for f in scan_source_code(source)) == expected


@pytest.mark.parametrize(("body", "expected"), [
    ("await asyncio.gather(t)", False),
    ("await asyncio.gather(t, other, return_exceptions=True)", False),
    ("await asyncio.gather(t, other)", True),
    ("await asyncio.wait([t])", False),
    ("await asyncio.wait({t}, return_when=asyncio.FIRST_COMPLETED)", True),
    ("await asyncio.wait({t}, timeout=1)", True),
    ("await asyncio.shield(t)", True),
    ("await unrelated.gather(t)", True),
])
def test_session_lifetime_join_forms(body: str, expected: bool) -> None:
    source = ("async def run():\n    async with AsyncSession() as db:\n"
              "        t = asyncio.create_task(work(db))\n" + indent(body, "        "))
    assert any(f.rule_id == "CG-034" for f in scan_source_code(source)) == expected


def test_dead_task_after_return() -> None:
    source = ("async def run():\n    async with AsyncSession() as db:\n"
              "        return\n        asyncio.create_task(work(db))\n")
    assert all(f.rule_id != "CG-034" for f in scan_source_code(source))


def test_encoded_file_cold_warm_and_safe_cli(tmp_path: Path) -> None:
    path = tmp_path / "example.py"
    body = "# coding: latin-1\n# café\nasync def run(db{annotation}):\n    await asyncio.gather(work(db), work(db))\n"
    runner = CliRunner()
    args = ["scan", str(path), "--format", "json", "--cache-dir", str(tmp_path / "cache")]
    path.write_bytes(body.format(annotation="").encode("latin-1"))
    result = runner.invoke(app, args)
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["findings"] == []
    path.write_bytes(body.format(annotation=": AsyncSession").encode("latin-1"))
    assert any(f.rule_id == "CG-031" for f in scan_file(path))
    for _ in range(2):
        result = runner.invoke(app, args)
        assert result.exit_code == 1, result.output
        finding, = json.loads(result.stdout)["findings"]
        assert finding["rule_id"] == "CG-031"
        assert len(finding["evidence"]) == 3
    path.write_bytes(b"# coding: nonexistent-encoding\n")
    assert runner.invoke(app, args).exit_code == 0


@pytest.mark.parametrize(("body", "expected"), [
    ("first = group.create_task(work(db))\nfor item in items:\n    await first\ngroup.create_task(work(db))", True),
    ("if flag:\n    group.create_task(work(db))\n    return\ngroup.create_task(work(db))", False),
    ("if flag:\n    return\nelse:\n    return\ngroup.create_task(work(db))\ngroup.create_task(work(db))", False),
])
def test_task_overlap_on_reachable_paths(body: str, expected: bool) -> None:
    source = ("async def run(db: AsyncSession, flag, items):\n"
              "    async with asyncio.TaskGroup() as group:\n" + indent(body, "        "))
    assert any(f.rule_id == "CG-031" for f in scan_source_code(source)) == expected


@pytest.mark.parametrize(("body", "expected"), [
    ("asyncio.create_task(db.commit())", True),
    ("await asyncio.create_task(db.commit())", False),
    ("while False:\n    asyncio.create_task(db.commit())", False),
])
def test_task_lifetime_on_session_methods(body: str, expected: bool) -> None:
    source = "async def run():\n    async with AsyncSession() as db:\n" + indent(body, "        ")
    assert any(f.rule_id == "CG-034" for f in scan_source_code(source)) == expected


def test_aliased_gather_session_lifetime() -> None:
    source = 'from asyncio import gather as join\nasync def run():\n    async with AsyncSession() as db:\n        task = asyncio.create_task(work(db))\n        await join(task)\n'
    assert any(f.rule_id == "CG-034" for f in scan_source_code(source)) is False


def test_explicit_wait_options_session_lifetime() -> None:
    source = '\nasync def run():\n    async with AsyncSession() as db:\n        task = asyncio.create_task(work(db))\n        await asyncio.wait([task], timeout=None, return_when=asyncio.ALL_COMPLETED)\n'
    assert any(f.rule_id == "CG-034" for f in scan_source_code(source)) is False


def test_dynamic_gather_options_session_lifetime() -> None:
    source = '\nasync def run():\n    async with AsyncSession() as db:\n        task = asyncio.create_task(work(db))\n        await asyncio.gather(task, **options)\n'
    assert any(f.rule_id == "CG-034" for f in scan_source_code(source)) is True


def test_first_exception_wait_session_lifetime() -> None:
    source = '\nasync def run():\n    async with AsyncSession() as db:\n        task = asyncio.create_task(work(db))\n        await asyncio.wait([task, other], return_when=asyncio.FIRST_EXCEPTION)\n'
    assert any(f.rule_id == "CG-034" for f in scan_source_code(source)) is True
