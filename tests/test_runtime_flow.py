"""Regression tests for runtime selection and loop simulation."""
from textwrap import dedent, indent

import pytest

from concurrency_guard.config import CGuardConfig
from concurrency_guard.scanner.ast_rules import scan_source_code


def findings(body: str, review: bool = False) -> set[str]:
    code = "import asyncio, functools\nasync def job(flag, key):\n" + indent(dedent(body), "    ")
    return {f.rule_id for f in scan_source_code(code, config=CGuardConfig(review_dispatch=review))}


def test_empty_zip_range() -> None:
    assert findings("""
        for i in zip(range(0),range(2)): asyncio.run(work())
        """) == set()


def test_enumerate_empty() -> None:
    assert findings("""
        for i,x in enumerate([],3): asyncio.run(work())
        """) == set()


def test_positive_step() -> None:
    assert findings("""
        for i in range(4,1,+1): asyncio.run(work())
        """) == set()


def test_nested_late_guard() -> None:
    assert findings("""
        key="sleep"
        for i in range(100):
            for j in range(100):
                if i==99 and j==99: key="run"
        getattr(asyncio,key)(work())
        """) == {'CG-037'}


def test_discard_nested_prefix() -> None:
    assert findings("""
        for k in ["run","sleep"]:
            for i in range(132000): getattr(asyncio,k)(work())
        """) == set()


def test_exact_range_budget() -> None:
    assert findings("""
        key="sleep"
        for i in range(262144):
            if i==262143 and i>=0: key="run"
        getattr(asyncio,key)(work())
        """) == {'CG-037'}


def test_huge_constant() -> None:
    assert findings("""
        for i in range(10_000_000): key="run"
        getattr(asyncio,key)(work())
        """) == {'CG-037'}


def test_empty_constant_preserves_input() -> None:
    assert findings("""
        key="sleep"
        for i in range(3,1): key="run"
        getattr(asyncio,key)(work())
        """) == set()


def test_nested_million_final_safe() -> None:
    assert findings("""
        key="run"
        for i in range(1000):
            for j in range(1000): key="sleep"
        getattr(asyncio,key)(work())
        """) == set()


def test_disjunctive_last() -> None:
    assert findings("""
        key="sleep"
        for i in range(5):
            if i==4 or i==10: key="run"
        getattr(asyncio,key)(work())
        """) == {'CG-037'}


def test_conjunction_safe_final() -> None:
    assert findings("""
        key='run'
        for i in range(75):
            for j in range(75):
                if i==74 and j==74: key='sleep'
        getattr(asyncio,key)(work())
        """) == set()


def test_reversed_guard() -> None:
    assert findings("""
        key="sleep"
        for i in range(6000):
            if 5998 < i: key="run"
        getattr(asyncio,key)(work())
        """) == {'CG-037'}


def test_index_set() -> None:
    assert findings("""
        key="sleep"
        for i in range(5000):
            if i in {4999,9999}: key="run"
        getattr(asyncio,key)(work())
        """) == {'CG-037'}


def test_negative_membership() -> None:
    assert findings("""
        key="sleep"
        for i in range(-2,2):
            if i not in (-2,-1,0,1): key="run"
        getattr(asyncio,key)(work())
        """) == set()


def test_chained_guard() -> None:
    assert findings("""
        key="sleep"
        for i in range(6000):
            if 5998 < i < 6000: key="run"
        getattr(asyncio,key)(work())
        """) == {'CG-037'}


def test_enumerated_range() -> None:
    assert findings("""
        key="sleep"
        for i,j in enumerate(range(5000),-1):
            if i==4998 and j==4999: key="run"
        getattr(asyncio,key)(work())
        """) == {'CG-037'}


def test_paired_ranges() -> None:
    assert findings("""
        key="sleep"
        for i,j in zip(range(5000),range(999999999)):
            if i==4999 and j==4999: key="run"
        getattr(asyncio,key)(work())
        """) == {'CG-037'}


def test_paired_end() -> None:
    assert findings("""
        key="sleep"
        for i,j in zip(range(3),range(99)):
            if j==3: key="run"
        getattr(asyncio,key)(work())
        """) == set()


def test_reverse_span() -> None:
    assert findings("""
        for i in reversed(range(6000)): pass
        [asyncio.run,safe][i](work())
        """) == {'CG-037'}


def test_exclusive_chain() -> None:
    assert findings("""
        key="sleep"
        for i in range(3):
            if 2 < i < 5: key="run"
        getattr(asyncio,key)(work())
        """) == set()


def test_partial_branch() -> None:
    assert findings("""
        import atexit
        async def close(): pass
        atexit.register(functools.partial(close) if flag else safe)
        """, review=True) == {'CG-042'}


def test_foreign_partial() -> None:
    assert findings("""
        import atexit
        async def close(): pass
        atexit.register(unknown.partial(close) if flag else safe)
        """, review=True) == set()


def test_dict_get() -> None:
    assert findings("""
        import atexit
        async def close(): pass
        atexit.register({"go":close}.get(key,safe))
        """, review=True) == {'CG-042'}


def test_dict_default() -> None:
    assert findings("""
        import atexit
        async def close(): pass
        atexit.register({"stay":safe}.get(key,close))
        """, review=True) == {'CG-042'}


def test_known_key() -> None:
    assert findings("""
        import atexit
        async def close(): pass
        atexit.register({"stay":safe}.get("stay",close))
        """, review=True) == set()


def test_saved_registry() -> None:
    assert findings("""
        import atexit
        async def close(): pass
        handlers={"a":close,"b":safe}
        atexit.register(handlers[key])
        """, review=True) == {'CG-042'}


def test_mutated_registry() -> None:
    assert findings("""
        import atexit
        async def close(): pass
        handlers={"a":close,"b":safe}
        handlers.clear()
        atexit.register(handlers[key])
        """, review=True) == set()


def test_random_choice() -> None:
    assert findings("""
        import atexit, random
        async def close(): pass
        atexit.register(random.choice([safe,close]))
        """, review=True) == {'CG-042'}


def test_exit_stack() -> None:
    assert findings("""
        import contextlib
        async def close(): pass
        contextlib.AsyncExitStack.callback(stack,close)
        """) == {'CG-041'}


def test_async_exit_stack() -> None:
    assert findings("""
        import contextlib
        async def close(): pass
        contextlib.AsyncExitStack.push_async_callback(stack,close)
        """) == set()


def test_normalized_keys() -> None:
    assert findings("""
        for k in [" RUN ","run "]: key=k
        getattr(asyncio,key.strip().lower())(work())
        """) == {'CG-037'}


def test_casefold_keys() -> None:
    assert findings("""
        key="RUN"
        getattr(asyncio,key.casefold())(work())
        """) == {'CG-037'}


def test_trim_keys() -> None:
    assert findings("""
        for token in ["op_run_v2"]: key=token
        getattr(asyncio,key.removeprefix("op_").removesuffix("_v2"))(work())
        """) == {'CG-037'}


def test_unknown_receiver_no_string_proof() -> None:
    assert findings("""
        getattr(asyncio,service.strip().lower())(work())
        """) == set()


def test_unsupported_strip_arguments() -> None:
    assert findings("""
        key='run'
        getattr(asyncio,key.strip('r'))(work())
        """) == set()


def test_unbound_random() -> None:
    assert findings("""
        import atexit
        async def close(): pass
        atexit.register(random.choice([safe,close]))
        """, review=True) == set()


def test_choice_alias() -> None:
    assert findings("""
        import atexit
        from random import choice as pick
        async def close(): pass
        atexit.register(pick([safe,close]))
        """, review=True) == {'CG-042'}


def test_oversized_hex_range_retains_independent_checks() -> None:
    value = "0x" + "f" * 5000
    assert findings(f"for i in range({value}): pass\nasyncio.run(work())") == {"CG-037"}


def test_oversized_dynamic_range_warns(caplog: pytest.LogCaptureFixture) -> None:
    assert not findings("for i in range(262145):\n    if i==0 and flag: key='run'\ngetattr(asyncio,key)(work())")
    assert "Partial dispatch analysis" in caplog.text


def test_trillion_fixed_writes() -> None:
    assert findings("""
        for i in range(1000000):
            for j in range(1000000): key="run"
        getattr(asyncio,key)(work())
        """) == {'CG-037'}


def test_inner_empty_range_preserves_previous_assignment() -> None:
    assert findings("""
        key="sleep"
        for i in range(1000000):
            for j in range(0): key="run"
        getattr(asyncio,key)(work())
        """) == set()


def test_fixed_ranges_leave_final_indices() -> None:
    assert findings("""
        for i in range(1000000,-1,-1):
            for j in range(1000000): pass
        [asyncio.run,safe][i](work())
        """) == {'CG-037'}
