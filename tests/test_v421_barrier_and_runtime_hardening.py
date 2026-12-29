"""Regression tests for barrier_engine, runtime_verifier, and simulator hardening."""
from __future__ import annotations

import ast
import sys
from pathlib import Path

import pytest

from concurrency_guard.runner.barrier_engine import run_dynamic_barrier_verification
from concurrency_guard.runner.runtime_verifier import _synthesize_arguments, verify_function
from concurrency_guard.scanner.ast_rules import ASTFinding
from concurrency_guard.simulator import extract_execution_steps, generate_pytest_reproducer


def test_runtime_verifier_synthesizes_typed_and_id_parameters(tmp_path: Path) -> None:
    """_synthesize_arguments supplies ints for *_id/int args and exact int deltas."""

    def sample(account_id: int, flag: bool, ratio: float, tag: str) -> None:
        pass

    args, kwargs = _synthesize_arguments(sample, {"count": 0})
    assert args == [1, True, 1.0, "count"]
    assert kwargs == {}

    target = tmp_path / "bool_state.py"
    target.write_text(
        "state = {'done': True}\n\n"
        "def mark(state):\n"
        "    state['done'] = True\n",
        encoding="utf-8",
    )
    res = verify_function(target, "mark", workers=2)
    assert res["expected_value"] == 0


@pytest.mark.asyncio
async def test_dynamic_barrier_verification_cleans_sys_modules_on_empty_file(tmp_path: Path) -> None:
    """run_dynamic_barrier_verification removes temporary modules from sys.modules."""
    target = tmp_path / "dyn_temp_mod.py"
    target.write_text("x = 1\n", encoding="utf-8")

    results = await run_dynamic_barrier_verification(target, workers=2)
    assert results == []
    assert "cguard_dyn_dyn_temp_mod" not in sys.modules


def test_simulator_handles_non_identifier_names_and_annassign_steps(tmp_path: Path) -> None:
    """generate_pytest_reproducer sanitizes invalid identifiers and traces AnnAssign writes."""
    src = tmp_path / "sim_case.py"
    src.write_text(
        "async def run(db):\n"
        "    item = await db.scalar(select(Item))\n"
        "    item.stock: int = 0\n"
        "    await db.commit()\n",
        encoding="utf-8",
    )
    finding = ASTFinding(
        rule_id="CG-001",
        filename=str(src),
        lineno=2,
        function_name="run",
        message="Unlocked query",
        suggested_fix_hint="Use with_for_update",
    )
    read_ln, mut_ln, commit_ln, steps = extract_execution_steps(finding)
    assert read_ln == 2
    assert mut_ln == 3
    assert commit_ln == 4
    assert len(steps) == 4

    lambda_finding = ASTFinding(
        rule_id="CG-001",
        filename=str(src),
        lineno=2,
        function_name="<lambda>",
        message="m",
        suggested_fix_hint="h",
    )
    code = generate_pytest_reproducer(lambda_finding, workers=2)
    ast.parse(code)
