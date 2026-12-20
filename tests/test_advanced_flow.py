"""Regression coverage for dependent loops and bounded dispatch."""
from textwrap import dedent, indent

from concurrency_guard.config import CGuardConfig
from concurrency_guard.scanner.ast_rules import scan_source_code


def runner(body: str, cap: int = 262144) -> bool:
    code = "import asyncio\nasync def job(flag):\n" + indent(dedent(body), "    ")
    config = CGuardConfig(max_loop_iterations=cap)
    return any(f.rule_id == "CG-037" for f in scan_source_code(code, config=config))


def test_budget_cache_partition() -> None:
    assert CGuardConfig().deterministic_hash() != CGuardConfig(max_loop_iterations=10).deterministic_hash()
