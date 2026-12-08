from __future__ import annotations

import ast
import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from concurrency_guard.cli import app
from concurrency_guard.patcher.cst_fixer import apply_all_fixes, apply_all_fixes_with_report
from concurrency_guard.scanner.ast_rules import scan_source_code


def rules(source: str) -> list[str]:
    return [f.rule_id for f in scan_source_code(source)]


def test_aliased_asyncio_is_not_an_unqualified_binding() -> None:
    source = "import asyncio as aio\nimport time\nasync def f(): time.sleep(1)\n"
    patched = apply_all_fixes(source)
    assert "import asyncio\n" in patched
    assert "await asyncio.sleep(1)" in patched


@pytest.mark.parametrize("header", ['"module docs"\n', '"module docs"\nfrom __future__ import annotations\n'])
def test_preserve_docstring_when_adding_import(header: str) -> None:
    source = header + "import time\nasync def f(): time.sleep(1)\n"
    patched = apply_all_fixes(source)
    assert ast.get_docstring(ast.parse(patched)) == "module docs"
    assert "await asyncio.sleep(1)" in patched
    compile(patched, "fixture.py", "exec")
