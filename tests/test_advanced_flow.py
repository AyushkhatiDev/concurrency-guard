"""Regression coverage for dependent loops and bounded dispatch."""
from pathlib import Path
from textwrap import dedent, indent

import pytest

from concurrency_guard.config import CGuardConfig, load_cguard_config
from concurrency_guard.scanner.ast_rules import scan_source_code


def runner(body: str, cap: int = 262144) -> bool:
    code = "import asyncio\nasync def job(flag):\n" + indent(dedent(body), "    ")
    config = CGuardConfig(max_loop_iterations=cap)
    return any(f.rule_id == "CG-037" for f in scan_source_code(code, config=config))


def test_budget_cache_partition() -> None:
    assert CGuardConfig().deterministic_hash() != CGuardConfig(max_loop_iterations=10).deterministic_hash()


@pytest.mark.parametrize("raw", ["true", "0", "-1", "1048577", '"25"'])
def test_invalid_limit(tmp_path: Path, raw: str) -> None:
    path = tmp_path / "pyproject.toml"
    path.write_text(f"[tool.cguard]\nmax_loop_iterations={raw}")
    with pytest.raises(ValueError, match="max_loop_iterations"):
        load_cguard_config(start_path=tmp_path, config_path=path)


def test_cutoff_does_not_prove_partial_target() -> None:
    body = 'for key in ["run","sleep"]:\n    getattr(asyncio,key)(work())'
    assert not runner(body, cap=1)
