"""Regression tests for flow analysis, async rules, engine, report, plugins, shared_state, diff_scope, and simulator."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from concurrency_guard.async_rules import task_coroutine
from concurrency_guard.callback_choices import candidates
from concurrency_guard.coroutine_reuse import reused_coroutines
from concurrency_guard.diff_scope import changed_python_paths
from concurrency_guard.discarded import discarded_calls
from concurrency_guard.engine import ParsedModule
from concurrency_guard.plugins import PluginError, load_plugins
from concurrency_guard.report import _extract_source_snippet, compute_audit_metrics
from concurrency_guard.scanner.ast_rules import ASTFinding
from concurrency_guard.shared_state import shared_writes
from concurrency_guard.simulator import extract_execution_steps, simulate_finding


def test_callback_choices_and_discarded_and_coroutine_reuse_hardening() -> None:
    expr = ast.parse("({0: a} | {1: b} | {'k': c})[idx]", mode="eval").body
    resolved = [ast.unparse(node) for node in candidates(expr)]
    assert resolved == ["a", "b", "c"]

    mod = ast.parse(
        "from typing import Any\n"
        "async def work(): pass\n"
        "async def main():\n"
        "    h: Any = work\n"
        "    h()\n"
    )
    assert any(defn.name == "work" for _, defn, _ in discarded_calls(mod))

    reuse_mod = ast.parse(
        "import asyncio\n"
        "async def step(): pass\n"
        "async def runner():\n"
        "    c = step()\n"
        "    for _ in {}:\n"
        "        await c\n"
        "    await c\n"
    )
    step_fn = reuse_mod.body[1]
    runner_fn = reuse_mod.body[2]
    assert isinstance(step_fn, ast.AsyncFunctionDef)
    assert isinstance(runner_fn, ast.AsyncFunctionDef)
    calls: dict[ast.Call, ast.AsyncFunctionDef] = {
        n: step_fn
        for n in ast.walk(reuse_mod)
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "step"
    }
    assert list(reused_coroutines(runner_fn, calls, {"asyncio": "asyncio"})) == []

    starred_call = ast.parse("asyncio.create_task(*pair)", mode="eval").body
    assert isinstance(starred_call, ast.Call)
    assert task_coroutine(starred_call) is None


def test_engine_report_plugins_shared_state_diff_scope_and_simulator(tmp_path: Path) -> None:
    pm = ParsedModule.from_source("x = 1\n", path="")
    assert pm.path == Path("<memory>")

    finding = ASTFinding("CG-001", "<memory>", 0, "fn", "Unlocked", "Use lock")
    metrics = compute_audit_metrics([finding], scanned_files=["<memory>"])
    assert metrics.files_scanned == 1
    assert metrics.clean_files_count == 0
    assert _extract_source_snippet("<memory>", 0) is None

    plugin_file = tmp_path / "bad_plugin.py"
    plugin_file.write_text(
        "class P:\n"
        "    rule_id = 123\n"
        "    severity = 'HIGH'\n"
        "    cwe = 'CWE-362'\n"
        "    def check(self, m): return []\n"
        "PLUGIN = P()\n",
        encoding="utf-8",
    )
    with pytest.raises(PluginError):
        load_plugins(tmp_path, ["bad_plugin.py"])

    shared_tree = ast.parse(
        "import asyncio\n"
        "from collections import OrderedDict\n"
        "STATE = OrderedDict()\n"
        "ITEMS = {k for k in range(3)}\n"
        "async def mutate():\n"
        "    cur = STATE.get('k', 0)\n"
        "    await asyncio.sleep(0)\n"
        "    STATE['k'] = cur + len(ITEMS)\n"
    )
    assert len(list(shared_writes(shared_tree))) >= 1

    with pytest.raises(ValueError, match="must not be empty"):
        changed_python_paths(tmp_path, "   ")

    missing = ASTFinding("CG-002", str(tmp_path / "missing.py"), -3, "pay", "Missing key", "Add header")
    _, _, _, steps = extract_execution_steps(missing, source_code="x = 1\n")
    assert steps[0].lineno >= 1
    trace = simulate_finding(missing)
    assert trace.rule_id == "CG-002"
