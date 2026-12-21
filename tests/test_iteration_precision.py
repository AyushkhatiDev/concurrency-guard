"""Regression cases for iteration reachability and dependent state."""
import ast
from textwrap import dedent, indent

import pytest

from concurrency_guard.loop_summaries import accumulate, coupled, nested, total
from concurrency_guard.scanner.ast_rules import scan_source_code


def runner(body: str) -> bool:
    code = "import asyncio\nasync def job(flag):\n" + indent(dedent(body), "    ")
    return any(f.rule_id == "CG-037" for f in scan_source_code(code))


def test_empty_product() -> None:
    assert not runner("""
        import itertools
        for v in itertools.product([],range(5)): asyncio.run(work())
        """)


def test_empty_repeated_pool() -> None:
    assert not runner("""
        import itertools
        for v in itertools.product([],repeat=2): asyncio.run(work())
        """)


def test_zero_repeat_emits_empty_tuple() -> None:
    assert runner("""
        import itertools
        for v in itertools.product([],repeat=0): asyncio.run(work())
        """)


def test_shadowed_product_remains_unknown() -> None:
    assert runner("""
        import itertools
        itertools=vendor
        for v in itertools.product([]): asyncio.run(work())
        """)


def test_singleton_pair() -> None:
    assert not runner("""
        import itertools
        for v in itertools.pairwise([1]): asyncio.run(work())
        """)


def test_pairwise_alias_over_single_range() -> None:
    assert not runner("""
        from itertools import pairwise as pairs
        for v in pairs(range(4,6,2)): asyncio.run(work())
        """)


def test_two_values_form_one_pair() -> None:
    assert runner("""
        import itertools
        for v in itertools.pairwise([1,2]): asyncio.run(work())
        """)


def test_negative_repeat() -> None:
    assert not runner("""
        import itertools
        for v in itertools.repeat("x",-2): asyncio.run(work())
        """)


def test_unbounded_repeat_may_run() -> None:
    assert runner("""
        from itertools import repeat
        for v in repeat(None): asyncio.run(work())
        """)


def test_empty_chain() -> None:
    assert not runner("""
        import itertools
        for v in itertools.chain([], (), range(0)): asyncio.run(work())
        """)


def test_unknown_chain_pool_may_yield() -> None:
    assert runner("""
        import itertools
        for v in itertools.chain([],vendor()): asyncio.run(work())
        """)


def test_empty_window() -> None:
    assert not runner("""
        import itertools
        for v in itertools.islice(range(8),0): asyncio.run(work())
        """)


def test_islice_past_end() -> None:
    assert not runner("""
        from itertools import islice
        for x in islice(range(10),10,None): asyncio.run(work())
        """)


def test_islice_unknown_stop_preserves_body() -> None:
    assert runner("""
        from itertools import islice
        for x in islice(xs,flag): asyncio.run(work())
        """)


def test_empty_adapter_runs_else() -> None:
    assert runner("""
        from itertools import chain
        for x in chain(): pass
        else: asyncio.run(work())
        """)


def test_zero_step() -> None:
    assert not runner("""
        for i in range(1,2,0): asyncio.run(work())
        else: asyncio.run(work())
        """)


def test_range_exception_handler_reachable() -> None:
    assert runner("""
        try:
            for i in range(1,2,0): pass
        except ValueError: asyncio.run(work())
        """)


def test_custom_zero_step_range() -> None:
    assert runner("""
        range=vendor
        for i in range(1,2,0): asyncio.run(work())
        """)


def test_pairwise_bytes() -> None:
    assert not runner("""
        import itertools
        for v in itertools.pairwise(b"a"): asyncio.run(work())
        """)


def test_strict_text() -> None:
    assert not runner("""
        for i,j in zip("ab","a",strict=True): pass
        else: asyncio.run(work())
        """)


def test_strict_paired() -> None:
    assert runner("""
        key="sleep"
        for i,j in zip(range(3),range(3),strict=True):
            if i==j: key="run"
        getattr(asyncio,key)(work())
        """)


def test_non_strict_shortest_pool() -> None:
    assert runner("""
        for i,key in zip([1],["run","sleep"],strict=False): pass
        getattr(asyncio,key)(work())
        """)


def test_strict_equal_safe_final() -> None:
    assert not runner("""
        for i,key in zip([1,2],["run","sleep"],strict=True): pass
        getattr(asyncio,key)(work())
        """)


def test_islice_registry() -> None:
    assert runner("""
        from itertools import islice
        for key in islice(["run","sleep"],1): pass
        getattr(asyncio,key)(work())
        """)


def test_islice_stride_keeps_last_selected_value() -> None:
    assert not runner("""
        import itertools
        for key in itertools.islice(["run","run","sleep"],0,None,2): pass
        getattr(asyncio,key)(work())
        """)


def test_islice_skips_huge_range_prefix() -> None:
    assert runner("""
        from itertools import islice
        for i in islice(range(1000000000),999999998,None): pass
        [safe,asyncio.run][i%2](work())
        """)


def test_overlapping() -> None:
    assert runner("""
        from itertools import pairwise
        key="sleep"
        for i,j in pairwise(range(10)):
            if i+j==17: key="run"
        getattr(asyncio,key)(work())
        """)


def test_pairwise_tracks_left_neighbor() -> None:
    assert runner("""
        from itertools import pairwise
        for key,other in pairwise(["sleep","run","sleep"]): pass
        getattr(asyncio,key)(work())
        """)


def test_pairwise_freezes_names_before_rebinding() -> None:
    assert not runner("""
        from itertools import pairwise
        key="sleep"
        for other,key in pairwise(["sleep","run",key]): pass
        getattr(asyncio,key)(work())
        """)


def test_repeat_bound() -> None:
    assert runner("""
        from itertools import repeat
        n=3
        for key in repeat("run",n): pass
        getattr(asyncio,key)(work())
        """)


def test_repeat_keeps_previous_binding_on_zero_count() -> None:
    assert not runner("""
        from itertools import repeat
        key="sleep"
        for key in repeat("run",0): pass
        getattr(asyncio,key)(work())
        """)


def test_chain_order() -> None:
    assert runner("""
        import itertools as it
        for key in it.chain(["sleep"],(),["run"]): pass
        getattr(asyncio,key)(work())
        """)


def test_chain_does_not_trust_unknown_suffix() -> None:
    assert not runner("""
        from itertools import chain
        for key in chain(["run"],vendor()): pass
        getattr(asyncio,key)(work())
        """)


def test_byte_indices() -> None:
    assert not runner("""
        from itertools import islice
        for i in islice(b"AB",2): pass
        [safe,asyncio.run][i%2](work())
        """)


def test_literal_bytes() -> None:
    assert runner("""
        for i in b"BA": pass
        [safe,asyncio.run][i%2](work())
        """)


def test_character_dispatch_order() -> None:
    assert runner("""
        key="sleep"
        for ch in "xyz":
            if ch=="z": key="run"
        getattr(asyncio,key)(work())
        """)


def test_sum_squares() -> None:
    assert runner("""
        n=0
        for i in range(0, 300000): n+=i*i
        key="run" if n==8999955000050000 else "sleep"
        getattr(asyncio,key)(work())
        """)


def test_cubic_descending() -> None:
    assert runner("""
        n=0
        for i in range(900000, 0, -3): n+=i*i*i-2*i+3
        key="run" if n==54675364500337500000000 else "sleep"
        getattr(asyncio,key)(work())
        """)


def test_signed_square() -> None:
    assert runner("""
        n=0
        for i in range(0, 300000): n+=-(i*i)
        key="run" if n==-8999955000050000 else "sleep"
        getattr(asyncio,key)(work())
        """)


def test_square_power() -> None:
    assert runner("""
        n=0
        for i in range(300000): n+=i**2
        key="run" if n==8999955000050000 else "sleep"
        getattr(asyncio,key)(work())
        """)


def test_nonlinear_counter_dependency_stays_unresolved() -> None:
    assert not runner("""
        n=1
        for i in range(2000000): n+=n*i
        key="run" if n==1 else "sleep"
        getattr(asyncio,key)(work())
        """)


def test_zero_length_sum_preserves_prior_values() -> None:
    assert runner("""
        i=4
        n=10
        for i in range(10,1): n+=i*i
        key="run" if n==10 and i==4 else "sleep"
        getattr(asyncio,key)(work())
        """)


def test_modulo_is_not_polynomial() -> None:
    assert runner("""
        n=0
        for i in range(20): n+=i%3
        key="run" if n==19 else "sleep"
        getattr(asyncio,key)(work())
        """)


def test_polynomial_parity() -> None:
    assert total([0, 1, 4], 4) == 14
    for power in (2, 3):
        stmt = ast.parse(f"for i in xs: s-=i**{power}+2*i-9").body[0]
        assert isinstance(stmt, ast.For)
        for start in range(-8, 9):
            for stop in range(-9, 10):
                for step in (-5, -2, -1, 1, 2, 5):
                    span = range(start, stop, step)
                    result = accumulate(stmt, span, {"s": frozenset({"scalar:11"})})
                    expected = 11 - sum(i**power+2*i-9 for i in span)
                    assert result == ({"s": expected, "i": span[-1]} if span else None)


def test_polynomial_rejections() -> None:
    for expression in ("i**99999999", "i**4", "i*i*i*i", "i*n", "other(i)", "i/2", "int(i)", "i<<1"):
        stmt = ast.parse(f"for i in xs: n+={expression}").body[0]
        assert isinstance(stmt, ast.For)
        assert accumulate(stmt, range(5), {"n": frozenset({"scalar:0"})}) is None


def test_coupled_prefix() -> None:
    assert runner("""
        x=0
        y=0
        for i in range(1000000):
            x+=1
            y+=x
        key="run" if y==500000500000 else "sleep"
        getattr(asyncio,key)(work())
        """)


def test_coupled_updates_observe_post_increment() -> None:
    assert runner("""
        x=2
        y=5
        for i in range(3):
            x+=i
            y-=x
        key="run" if y==-5 else "sleep"
        getattr(asyncio,key)(work())
        """)


def test_coupled_counter_final_induction() -> None:
    assert runner("""
        x=0
        y=0
        for i in range(1000000,0,-1):
            x-=1
            y+=x
        key="run" if i==1 and x==-1000000 and y==-500000500000 else "sleep"
        getattr(asyncio,key)(work())
        """)


def test_coupled_alias_uses_normal_simulation() -> None:
    assert runner("""
        x=1
        for i in range(3):
            x+=1
            x+=x
        key="run" if x==22 else "sleep"
        getattr(asyncio,key)(work())
        """)


def test_coupled_differential() -> None:
    stmt = ast.parse("for i in seq:\n    x-=i**3+1\n    y+=x").body[0]
    assert isinstance(stmt, ast.For)
    for start in range(-6, 7):
        for stop in range(-8, 9):
            for step in (1, 2, -3):
                seq = range(start, stop, step)
                x, y = 4, -8
                for i in seq:
                    x -= i**3+1
                    y += x
                actual = coupled(stmt, seq, {"x": frozenset({"scalar:4"}), "y": frozenset({"scalar:-8"})})
                assert actual == ({"x": x, "y": y, "i": seq[-1]} if seq else None)


def test_rectangle() -> None:
    assert runner("""
        n=0
        for i in range(1000000):
            for j in range(1000000): n+=i+j
        key="run" if n==999999000000000000 else "sleep"
        getattr(asyncio,key)(work())
        """)


def test_empty_rectangle_preserves_inner_target() -> None:
    assert runner("""
        n=15
        j=8
        for i in range(1000000):
            for j in range(0): n+=i+j
        key="run" if n==15 and j==8 and i==999999 else "sleep"
        getattr(asyncio,key)(work())
        """)


def test_negative_inner_stride_preserves_final_indices() -> None:
    assert runner("""
        n=0
        for i in range(1000000):
            for j in range(8,0,-3): n-=j
        key="run" if n==-15000000 and j==2 else "sleep"
        getattr(asyncio,key)(work())
        """)


def test_triangle_sum() -> None:
    assert runner("""
        n=0
        for i in range(1000000):
            for j in range(i): n+=1
        key="run" if n==499999500000 else "sleep"
        getattr(asyncio,key)(work())
        """)


def test_affine_width() -> None:
    assert runner("""
        n=0
        for i in range(1000000):
            for j in range(2*i+1): n+=1
        key="run" if n==1000000000000 else "sleep"
        getattr(asyncio,key)(work())
        """)


def test_decreasing_width_matches_reversed_triangle() -> None:
    assert runner("""
        n=0
        for i in range(1000000):
            for j in range(1000000-i): n+=1
        key="run" if n==500000500000 and j==0 else "sleep"
        getattr(asyncio,key)(work())
        """)


def test_trailing_empty_row_retains_last_live_index() -> None:
    assert runner("""
        j=9
        n=0
        for i in range(4):
            for j in range(3-i): n+=1
        key="run" if n==6 and j==0 else "sleep"
        getattr(asyncio,key)(work())
        """)


def test_mixed_negative_width_falls_back_to_iteration() -> None:
    assert runner("""
        n=0
        for i in range(6):
            for j in range(i-2): n+=1
        key="run" if n==6 else "sleep"
        getattr(asyncio,key)(work())
        """)


def test_nested_else_mutations_are_not_folded() -> None:
    assert runner("""
        n=0
        for i in range(4):
            for j in range(i): n+=1
            else: n+=10
        key="run" if n==46 else "sleep"
        getattr(asyncio,key)(work())
        """)


def test_outer_else_runs_once_after_nested_summary() -> None:
    assert runner("""
        n=0
        for i in range(1000000):
            for j in range(i): n+=1
        else: n+=1
        key="run" if n==499999500001 else "sleep"
        getattr(asyncio,key)(work())
        """)


def test_nested_native_parity() -> None:
    for slope in range(-2, 4):
        for offset in range(6):
            code = f"for i in seq:\n    for j in range({slope}*i+{offset}): n+=i*i*j-3*j+1"
            node = ast.parse(code).body[0]
            assert isinstance(node, ast.For)
            for size in range(1, 13):
                span = range(size)
                result = nested(node, span, {"n": frozenset({"scalar:8"})}, {})
                last = slope*(size-1)+offset
                if last <= 0:
                    assert result is None
                else:
                    count = 8 + sum(i*i*j-3*j+1 for i in span for j in range(slope*i+offset))
                    assert result == {"i": size-1, "j": last-1, "n": count}


@pytest.mark.parametrize("update", ["n+=i*n", "n+=external(i)", "n+=other", "i+=j", "j+=i"])
def test_nested_reject_aliased_or_dynamic(update: str) -> None:
    node = ast.parse(f"for i in seq:\n    for j in range(i): {update}").body[0]
    assert isinstance(node, ast.For)
    assert nested(node, range(7), {"n": frozenset({"scalar:3"})}, {}) is None


def test_triangle_difference() -> None:
    assert runner("""
        key="sleep"
        for i in range(1000000):
            for j in range(i):
                if j-i==-999999: key="run"
        getattr(asyncio,key)(work())
        """)


def test_strict_triangle_excludes_diagonal_difference() -> None:
    assert not runner("""
        key="sleep"
        for i in range(1000000):
            for j in range(i):
                if i-j==0: key="run"
        getattr(asyncio,key)(work())
        """)


def test_inclusive_triangle_reaches_diagonal() -> None:
    assert runner("""
        key="sleep"
        for i in range(1000000):
            for j in range(i+1):
                if j-i==0: key="run"
        getattr(asyncio,key)(work())
        """)


def test_triangle_order() -> None:
    assert runner("""
        key="sleep"
        for i in range(1000000):
            for j in range(i):
                if 1999996 < i+j: key="run"
        getattr(asyncio,key)(work())
        """)


def test_triangle_unreachable_bound() -> None:
    assert not runner("""
        key="sleep"
        for i in range(1000000):
            for j in range(i):
                if i+j>=1999998: key="run"
        getattr(asyncio,key)(work())
        """)


def test_single_pair_inequality_excludes_equal() -> None:
    assert not runner("""
        key="sleep"
        for i in range(2):
            for j in range(i):
                if i+j!=1: key="run"
        getattr(asyncio,key)(work())
        """)


def test_boolean_selector() -> None:
    assert runner("""
        enabled=True
        key="run" if enabled else "sleep"
        getattr(asyncio,key)(work())
        """)


def test_empty_text_branch() -> None:
    assert runner("""
        token=""
        key="sleep" if token else "run"
        getattr(asyncio,key)(work())
        """)


def test_mixed_truth() -> None:
    assert not runner("""
        i=0 if flag else 1
        key="sleep" if i else "run"
        if i: return
        getattr(asyncio,key)(work())
        """)


def test_null_identity() -> None:
    assert runner("""
        mode=None
        key="sleep" if mode is not None else "run"
        getattr(asyncio,key)(work())
        """)


def test_boolean_identity_is_distinct_from_integer() -> None:
    assert not runner("""
        enabled=1
        key="run" if enabled is True else "sleep"
        getattr(asyncio,key)(work())
        """)


def test_prefix_filter() -> None:
    assert runner("""
        key="run" if flag else "sleep"
        if not key.startswith("r"): return
        getattr(asyncio,key)(work())
        """)


def test_suffix_filter_removes_unsafe_target() -> None:
    assert not runner("""
        key="run" if flag else "sleep"
        if key.endswith("un"): return
        getattr(asyncio,key)(work())
        """)


def test_late_nested_selection() -> None:
    assert runner("""
        key="sleep"
        for i in range(520):
            for j in range(520):
                if i==519 and j==519: key="run"
        getattr(asyncio,key)(work())
        """)
