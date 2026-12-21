"""Regression coverage for dependent loops and bounded dispatch."""
import ast
from pathlib import Path
from textwrap import dedent, indent

import pytest

from concurrency_guard.config import CGuardConfig, load_cguard_config
from concurrency_guard.loop_values import counter_update
from concurrency_guard.scanner.ast_rules import scan_source_code


def runner(body: str, cap: int = 524288) -> bool:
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


def test_limit_cli_precedence(tmp_path: Path) -> None:
    from typer.testing import CliRunner

    from concurrency_guard.cli import app

    source = tmp_path / "app.py"
    source.write_text('import asyncio\nasync def f():\n    for key in ["sleep","run"]: pass\n    getattr(asyncio,key)(work())')
    config = tmp_path / "pyproject.toml"
    config.write_text("[tool.cguard]\nmax_loop_iterations=1")
    args = ["scan", str(source), "--config", str(config), "--no-cache"]
    assert CliRunner().invoke(app, args).exit_code == 0
    assert CliRunner().invoke(app, args + ["--max-loop-iterations", "2"]).exit_code == 1
    assert CliRunner().invoke(app, args + ["--max-loop-iterations", "0"]).exit_code == 2


def test_offset_sum() -> None:
    assert runner("""
        n=0
        for i in range(1000000): n+=i+1
        key="run" if n==500000500000 else "sleep"
        getattr(asyncio,key)(work())
        """)


def test_large_sum() -> None:
    assert runner("""
        n=0
        for i in range(200000): n+=2*i+1
        key="run" if n==40000000000 else "sleep"
        getattr(asyncio,key)(work())
        """)


def test_negated_sum() -> None:
    assert runner("""
        n=0
        for i in range(1000000,0,-2): n-=-(i*2-1)
        key="run" if n==500000500000 else "sleep"
        getattr(asyncio,key)(work())
        """)


def test_affine_python_parity() -> None:
    for slope in (-3, 0, 1, 4):
        for offset in (-5, 0, 2):
            node = ast.parse(f"for i in xs: n+={slope}*i+{offset}").body[0]
            assert isinstance(node, ast.For)
            for start in range(-5, 6):
                for stop in range(-5, 6):
                    for step in (-3, -1, 1, 2):
                        span = range(start, stop, step)
                        total = sum(slope*i+offset for i in span)
                        actual = counter_update(node, span, {"n": frozenset({"scalar:0"})})
                        assert actual == (("n", total) if span else None)


@pytest.mark.parametrize("expr", ["i*i", "n+i", "i+f()", "i//2", "other*i"])
def test_reject_non_affine(expr: str) -> None:
    node = ast.parse(f"for i in xs: n+={expr}").body[0]
    assert isinstance(node, ast.For)
    assert counter_update(node, range(99), {"n": frozenset({"scalar:0"})}) is None


def test_triangle_last() -> None:
    assert runner("""
        key="sleep"
        for i in range(520):
            for j in range(i):
                if i+j==1037: key="run"
        getattr(asyncio,key)(work())
        """)


def test_triangle_miss() -> None:
    assert not runner("""
        key="sleep"
        for i in range(520):
            for j in range(i):
                if i+j==1038: key="run"
        getattr(asyncio,key)(work())
        """)


def test_triangle_exit() -> None:
    assert runner("""
        for i in range(1000000):
            for j in range(i):
                if i+j==1: x=1
        else: key="run" if j+1==i else "sleep"
        getattr(asyncio,key)(work())
        """)


def test_triangle_diagonal() -> None:
    assert runner("""
        key="sleep"
        for i in range(600):
            for j in range(i+1):
                if i+j==1198: key="run"
        getattr(asyncio,key)(work())
        """)


def test_triangle_commuted() -> None:
    assert runner("""
        key="sleep"
        for i in range(600):
            for j in range(i):
                if 15==j+i: key="run"
        getattr(asyncio,key)(work())
        """)


def test_product() -> None:
    assert runner("""
        import itertools
        key="sleep"
        for i,j in itertools.product(range(4),range(4)):
            if i+j==6: key="run"
        getattr(asyncio,key)(work())
        """)


def test_product_literals() -> None:
    assert runner("""
        from itertools import product as pairs
        for x,key in pairs(range(3),["sleep","run"]): pass
        getattr(asyncio,key)(work())
        """)


def test_product_repeat() -> None:
    assert runner("""
        from itertools import product
        key="sleep"
        for i,j in product(range(3),repeat=2):
            if i+j==4: key="run"
        getattr(asyncio,key)(work())
        """)


def test_product_empty() -> None:
    assert runner("""
        from itertools import product
        key="run"
        for i,j in product(range(1000000000),[]): key="sleep"
        getattr(asyncio,key)(work())
        """)


def test_product_unknown() -> None:
    assert not runner("""
        key="sleep"
        for i,j in vendor.product(range(4),range(4)):
            if i+j==6: key="run"
        getattr(asyncio,key)(work())
        """)


def test_product_cap() -> None:
    assert not runner("""
        import itertools
        key="sleep"
        for i,j in itertools.product(range(1000000000000000000000),range(5000)): key="run"
        getattr(asyncio,key)(work())
        """)


def test_late_break() -> None:
    assert runner("""
        key="sleep"
        for i in range(5):
            key="run"
            if i==2: break
        else: key="sleep"
        getattr(asyncio,key)(work())
        """)


def test_after_break() -> None:
    assert not runner("""
        key="run"
        for i in range(5):
            key="sleep"
            if i==2: break
            key="run"
        getattr(asyncio,key)(work())
        """)


def test_late_continue() -> None:
    assert runner("""
        for i in range(3):
            key="run"
            if i==2: continue
            key="sleep"
        getattr(asyncio,key)(work())
        """)


def test_computed_continue() -> None:
    assert runner("""
        for i in range(4):
            pos=i%2
            if i==3: continue
            pos=0
        [safe,asyncio.run][pos](work())
        """)


def test_named_empty() -> None:
    assert not runner("""
        n=0
        for i in range(n): asyncio.run(work())
        """)


def test_shadowed_range() -> None:
    assert runner("""
        range=vendor
        n=0
        for i in range(n): asyncio.run(work())
        """)


def test_named_else() -> None:
    assert runner("""
        n=-3
        for i in range(n): pass
        else: asyncio.run(work())
        """)


def test_typed_empty() -> None:
    assert not runner("""
        n:int=5
        for i in range(n,1): asyncio.run(work())
        """)


def test_strict_exit() -> None:
    assert not runner("""
        key="sleep"
        for a,b in zip([], [1],strict=True): pass
        else: key="run"
        getattr(asyncio,key)(work())
        """)


def test_strict_huge() -> None:
    assert not runner("""
        for i,j in zip(range(10),range(100000000000000000000),strict=True): pass
        else: asyncio.run(work())
        """)


def test_strict_prefix() -> None:
    assert runner("""
        for i,j in zip([1],[1,2],strict=True): asyncio.run(work())
        """)


def test_strict_handler() -> None:
    assert runner("""
        try:
            for i,j in zip([], [1],strict=True): pass
        except ValueError: asyncio.run(work())
        """)


def test_strict_break() -> None:
    assert runner("""
        for i,j in zip([1],[1,2],strict=True): break
        asyncio.run(work())
        """)


def test_strict_equal() -> None:
    assert runner("""
        for i,j in zip([1],[2],strict=True): pass
        else: asyncio.run(work())
        """)


def test_large_simulation() -> None:
    assert runner("""
        key="sleep"
        for i in range(520):
            for j in range(i):
                if i==519 and j==518: key="run"
        getattr(asyncio,key)(work())
        """)
