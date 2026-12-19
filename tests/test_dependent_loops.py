"""Dependent bounds, recurrence and runtime selection regressions."""
import ast
from textwrap import dedent, indent

from concurrency_guard.config import CGuardConfig
from concurrency_guard.loop_values import counter_update
from concurrency_guard.scanner.ast_rules import scan_source_code


def findings(body: str, review: bool = False) -> set[str]:
    code = "import asyncio, functools\nasync def job(flag, key):\n" + indent(dedent(body), "    ")
    return {f.rule_id for f in scan_source_code(code, config=CGuardConfig(review_dispatch=review))}


def test_opaque_unpack() -> None:
    assert findings("""
        key="run"
        key,other=vendor()
        getattr(asyncio,key)(work())
        """) == set()


def test_odd_swap() -> None:
    assert findings("""
        key="run"
        other="sleep"
        for i in range(3): key,other=other,key
        getattr(asyncio,key)(work())
        """) == set()


def test_even_swap() -> None:
    assert findings("""
        key,other="run","sleep"
        for i in range(6): key,other=other,key
        getattr(asyncio,key)(work())
        """) == {'CG-037'}


def test_repeat_target() -> None:
    assert findings("""
        key,key="sleep","run"
        getattr(asyncio,key)(work())
        """) == {'CG-037'}


def test_computed_slot() -> None:
    assert findings("""
        i=4
        j=i-3
        [safe,asyncio.run][j](work())
        """) == {'CG-037'}


def test_index_compare() -> None:
    assert findings("""
        key="sleep"
        for i,j in zip(range(4),range(3,-1,-1)):
            if i>j: key="run"
        getattr(asyncio,key)(work())
        """) == {'CG-037'}


def test_scaled() -> None:
    assert findings("""
        key="sleep"
        for i in range(20):
            if i*3+2==35: key="run"
        getattr(asyncio,key)(work())
        """) == {'CG-037'}


def test_signed_modulo() -> None:
    assert findings("""
        key="sleep"
        for i in range(4):
            if i % -3 == -2: key="run"
        getattr(asyncio,key)(work())
        """) == {'CG-037'}


def test_buckets() -> None:
    assert findings("""
        key="sleep"
        for i in range(-7,0):
            if i//3 == -3: key="run"
        getattr(asyncio,key)(work())
        """) == {'CG-037'}


def test_zero_divisor_does_not_abort_scan() -> None:
    assert findings("""
        i=5
        j=i%0
        asyncio.run(work())
        """) == {'CG-037'}


def test_mask() -> None:
    assert findings("""
        key="sleep"
        for i in range(8):
            if i & 3 == 2: key="run"
        getattr(asyncio,key)(work())
        """) == {'CG-037'}


def test_chained_offset() -> None:
    assert findings("""
        key="sleep"
        for i in range(50):
            if 4 < i+2 < 6: key="run"
        getattr(asyncio,key)(work())
        """) == {'CG-037'}


def test_mixed_chain() -> None:
    assert findings("""
        key="sleep"
        for i in range(10):
            if i < i+1 <= 9: key="run"
        getattr(asyncio,key)(work())
        """) == {'CG-037'}


def test_triangle() -> None:
    assert findings("""
        key="sleep"
        for i in range(5):
            for j in range(i):
                if j==3: key="run"
        getattr(asyncio,key)(work())
        """) == {'CG-037'}


def test_empty_inner() -> None:
    assert findings("""
        key="sleep"
        for i in range(10):
            for j in range(i,i): key="run"
        getattr(asyncio,key)(work())
        """) == set()


def test_signed_bounds() -> None:
    assert findings("""
        key="sleep"
        step=-2
        for i in range(8):
            for j in range(i+1,i-3,step):
                if j==8: key="run"
        getattr(asyncio,key)(work())
        """) == {'CG-037'}


def test_enumerate_dynamic() -> None:
    assert findings("""
        key="sleep"
        for i in range(4):
            for j,v in enumerate(range(i),start=i):
                if j==5: key="run"
        getattr(asyncio,key)(work())
        """) == {'CG-037'}


def test_zip_dynamic() -> None:
    assert findings("""
        key="sleep"
        for i in range(4):
            for j,k in zip(range(i),range(i,2*i)):
                if j+k==7: key="run"
        getattr(asyncio,key)(work())
        """) == {'CG-037'}


def test_reverse_dynamic() -> None:
    assert findings("""
        count=6
        for i in reversed(range(count)): pass
        [asyncio.run,safe][i](work())
        """) == {'CG-037'}


def test_enumerate_literal() -> None:
    assert findings("""
        offset=9
        key="sleep"
        for i,x in enumerate(["sleep","run"],offset):
            if i==10: key=x
        getattr(asyncio,key)(work())
        """) == {'CG-037'}


def test_deep_dependent() -> None:
    assert findings("""
        key="sleep"
        for i in range(400):
            for j in range(i):
                if i+j==797: key="run"
        getattr(asyncio,key)(work())
        """) == {'CG-037'}


def test_deep_safe() -> None:
    assert findings("""
        key="run"
        for i in range(400):
            for j in range(i):
                if i+j==797: key="sleep"
        getattr(asyncio,key)(work())
        """) == set()


def test_wrapped_index() -> None:
    assert findings("""
        i=9
        [safe,asyncio.run][i%2](work())
        """) == {'CG-037'}


def test_carried_sum() -> None:
    assert findings("""
        total=0
        for i in range(5): total+=i
        [asyncio.run,safe][total%2](work())
        """) == {'CG-037'}


def test_unknown_counter() -> None:
    assert findings("""
        i=0
        i+=vendor()
        [asyncio.run,safe][i](work())
        """) == set()


def test_break_else() -> None:
    assert findings("""
        key="run"
        for i in range(4):
            if i==3: break
        else: key="sleep"
        getattr(asyncio,key)(work())
        """) == {'CG-037'}


def test_exhausted_else() -> None:
    assert findings("""
        key="run"
        for i in range(4):
            if i==7: break
        else: key="sleep"
        getattr(asyncio,key)(work())
        """) == set()


def test_break_index() -> None:
    assert findings("""
        for i in range(100):
            if i==1: break
        [safe,asyncio.run][i](work())
        """) == {'CG-037'}


def test_continue_index() -> None:
    assert findings("""
        key="sleep"
        for i in range(6):
            if i==5: continue
            key="run"
        getattr(asyncio,key)(work())
        """) == {'CG-037'}


def test_periodic_skip() -> None:
    assert findings("""
        key="sleep"
        for i in range(8):
            if i%2==1: continue
            if i==6: key="run"
        getattr(asyncio,key)(work())
        """) == {'CG-037'}


def test_continue_else() -> None:
    assert findings("""
        key="sleep"
        for i in range(3):
            if i>=0: continue
        else: key="run"
        getattr(asyncio,key)(work())
        """) == {'CG-037'}


def test_early_billion() -> None:
    assert findings("""
        key="sleep"
        for i in range(1000000000):
            if i==4: break
            key="run"
        getattr(asyncio,key)(work())
        """) == {'CG-037'}


def test_truthy_index() -> None:
    assert findings("""
        key="sleep"
        for i in range(2):
            if i: key="run"
        getattr(asyncio,key)(work())
        """) == {'CG-037'}


def test_zero_index() -> None:
    assert findings("""
        key="sleep"
        for i in range(1):
            if i: key="run"
        getattr(asyncio,key)(work())
        """) == set()


def test_parity() -> None:
    assert findings("""
        key="sleep"
        for i in range(5):
            if i%2: key="run"
        getattr(asyncio,key)(work())
        """) == {'CG-037'}


def test_billion_counter() -> None:
    assert findings("""
        n=2
        for i in range(1000000000): n+=3
        key="run" if n==3000000002 else "sleep"
        getattr(asyncio,key)(work())
        """) == {'CG-037'}


def test_descending_counter() -> None:
    assert findings("""
        n=1000000
        for i in range(2000000,0,-2): n-=1
        key="run" if n==0 else "sleep"
        getattr(asyncio,key)(work())
        """) == {'CG-037'}


def test_huge_index_sum() -> None:
    assert findings("""
        n=0
        for i in range(1000000): n+=i
        key="run" if n==499999500000 else "sleep"
        getattr(asyncio,key)(work())
        """) == {'CG-037'}


def test_counter_empty() -> None:
    assert findings("""
        n=1
        i=7
        for i in range(0): n+=i
        key="run" if n==1 and i==7 else "sleep"
        getattr(asyncio,key)(work())
        """) == {'CG-037'}


def test_counter_else() -> None:
    assert findings("""
        n=0
        for i in range(1000000): n+=1
        else: n-=1
        key="run" if n==i else "sleep"
        getattr(asyncio,key)(work())
        """) == {'CG-037'}


def test_counter_rebound() -> None:
    assert findings("""
        i=0
        for i in range(4): i+=i
        key="run" if i==6 else "sleep"
        getattr(asyncio,key)(work())
        """) == {'CG-037'}


def test_wide_counter() -> None:
    assert findings("""
        n=0
        for i in range(100000000000000000000): n+=1
        key="run" if n==100000000000000000000 else "sleep"
        getattr(asyncio,key)(work())
        """) == {'CG-037'}


def test_counter_summary_matches_python() -> None:
    for update in ("n+=i", "n-=i", "n+=3", "n-=-2"):
        loop_node = ast.parse(f"for i in span: {update}").body[0]
        assert isinstance(loop_node, ast.For)
        for start in range(-6, 7):
            for stop in range(-6, 7):
                for step in (-3, -2, -1, 1, 2, 3):
                    span = range(start, stop, step)
                    actual = counter_update(loop_node, span, {"n": frozenset({"scalar:7"})})
                    if not span:
                        assert actual is None
                        continue
                    delta = {"n+=i": sum(span), "n-=i": -sum(span),
                             "n+=3": 3 * len(span), "n-=-2": 2 * len(span)}[update]
                    assert actual == ("n", 7 + delta)


def test_negated_stride() -> None:
    assert findings("""
        step=2
        n=0
        for i in range(7,0,-step): n+=i
        key="run" if n==16 else "sleep"
        getattr(asyncio,key)(work())
        """) == {'CG-037'}
