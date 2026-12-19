"""Selector analysis and callback precision regressions."""
from textwrap import dedent, indent

from concurrency_guard.config import CGuardConfig
from concurrency_guard.scanner.ast_rules import scan_source_code


def findings(body: str, review: bool = False) -> set[str]:
    code = "import asyncio, functools\nasync def job(flag, key):\n" + indent(dedent(body), "    ")
    return {f.rule_id for f in scan_source_code(code, config=CGuardConfig(review_dispatch=review))}


def test_empty_start() -> None:
    assert findings("""
        for i,x in enumerate([],start=3): asyncio.run(work())
        """) == set()


def test_empty_slice() -> None:
    assert findings("""
        for i in range(10)[3:2]: asyncio.run(work())
        """) == set()


def test_negative_slice_final_index() -> None:
    assert findings("""
        for i in range(100000)[::-1]: pass
        [asyncio.run,safe][i](work())
        """) == {'CG-037'}


def test_dynamic_slice_does_not_assume_empty() -> None:
    assert findings("""
        for i in range(10)[key:]: asyncio.run(work())
        """) == {'CG-037'}


def test_empty_strict_zip() -> None:
    assert findings("""
        for i,j in zip([],[],strict=True): asyncio.run(work())
        """) == set()


def test_early_return() -> None:
    assert findings("""
        for i in range(15000):
            if i==0: return
        getattr(asyncio,key)(work())
        """) == set()


def test_late_nested() -> None:
    assert findings("""
        key="sleep"
        for i in range(200):
            for j in range(200):
                if i==199 and j==199: key="run"
        getattr(asyncio,key)(work())
        """) == {'CG-037'}


def test_safe_nested_last_write() -> None:
    assert findings("""
        key="run"
        for i in range(200):
            for j in range(200):
                if i==199 and j==199: key="sleep"
        getattr(asyncio,key)(work())
        """) == set()


def test_enumerate_offset() -> None:
    assert findings("""
        key="sleep"
        for i,x in enumerate(range(17000), start=-2):
            if i==16997: key="run"
        getattr(asyncio,key)(work())
        """) == {'CG-037'}


def test_long_zip() -> None:
    assert findings("""
        key="sleep"
        for i,j in zip(range(18000),range(30000)):
            if j==17999: key="run"
        getattr(asyncio,key)(work())
        """) == {'CG-037'}


def test_long_reverse() -> None:
    assert findings("""
        key="sleep"
        for i in reversed(range(17000)):
            if i==0: key="run"
        getattr(asyncio,key)(work())
        """) == {'CG-037'}


def test_billion_guard() -> None:
    assert findings("""
        key="sleep"
        for i in range(1000000000):
            if i==123456789: key="run"
        getattr(asyncio,key)(work())
        """) == {'CG-037'}


def test_odd_stride() -> None:
    assert findings("""
        key="sleep"
        for i in range(0,1000000000,2):
            if i==999999999: key="run"
        getattr(asyncio,key)(work())
        """) == set()


def test_excluded_index() -> None:
    assert findings("""
        key="sleep"
        for i in range(99999999,-1,-1):
            if i!=0: key="run"
        getattr(asyncio,key)(work())
        """) == {'CG-037'}


def test_monotone_guard() -> None:
    assert findings("""
        key="sleep"
        for i in range(1000000000):
            if i<10: key="run"
        getattr(asyncio,key)(work())
        """) == {'CG-037'}


def test_guard_else_overwrites_intermediate() -> None:
    assert findings("""
        for i in range(10_000_000):
            if i==88: key='run'
            else: key='sleep'
        getattr(asyncio,key)(work())
        """) == set()


def test_guard_preserves_last_index() -> None:
    assert findings("""
        for i in range(99999999,-1,-1):
            if i==45: key='run'
        [asyncio.run,safe][i](work())
        """) == {'CG-037'}


def test_huge_reverse_compare() -> None:
    assert findings("""
        key="sleep"
        for i in range(1_000_000_000):
            if 88888 == i: key="run"
        getattr(asyncio,key)(work())
        """) == {'CG-037'}


def test_nested_guard_summary() -> None:
    assert findings("""
        key="sleep"
        for i in range(1000000):
            for j in range(1000000):
                if j==750000: key="run"
        getattr(asyncio,key)(work())
        """) == {'CG-037'}


def test_guard_rejects_carried_state() -> None:
    assert findings("""
        key="sleep"
        for i in range(1000000):
            if i==5: key=unknown()
        getattr(asyncio,key)(work())
        """) == set()


def test_saved_get() -> None:
    assert findings("""
        import atexit
        async def close(): pass
        d={"x":close}
        atexit.register(d.get(key,safe))
        """, review=True) == {'CG-042'}


def test_attr_choice() -> None:
    assert findings("""
        import atexit
        async def close(): pass
        atexit.register({"go":close,"stay":safe}[request.action])
        """, review=True) == {'CG-042'}


def test_request_key() -> None:
    assert findings("""
        import atexit
        async def close(): pass
        atexit.register({"go":close}.get(request["action"],safe))
        """, review=True) == {'CG-042'}


def test_union_choice() -> None:
    assert findings("""
        import atexit
        async def close(): pass
        atexit.register(({"a":safe}|{"b":close})[key])
        """, review=True) == {'CG-042'}


def test_union_replaced() -> None:
    assert findings("""
        import atexit
        async def close(): pass
        atexit.register(({"a":close}|{"a":safe,"b":other})[key])
        """, review=True) == set()


def test_conditional_registry() -> None:
    assert findings("""
        import atexit
        async def close(): pass
        atexit.register(({"x":safe} if flag else {"x":close})[key])
        """, review=True) == {'CG-042'}


def test_dead_registry() -> None:
    assert findings("""
        import atexit
        async def close(): pass
        atexit.register(({"x":safe} if True else {"x":close})[key])
        """, review=True) == set()


def test_future_choice() -> None:
    assert findings("""
        async def close(f): pass
        asyncio.Future().add_done_callback(close if flag else safe)
        """, review=True) == {'CG-042'}


def test_saved_future() -> None:
    assert findings("""
        async def close(f): pass
        task=asyncio.Future()
        task.add_done_callback(close if flag else safe)
        """, review=True) == {'CG-042'}


def test_foreign_future() -> None:
    assert findings("""
        async def close(f): pass
        task=vendor.Future()
        task.add_done_callback(close if flag else safe)
        """, review=True) == set()


def test_named_loop() -> None:
    assert findings("""
        async def close(): pass
        asyncio.get_running_loop().call_soon(callback=close if flag else safe)
        """, review=True) == {'CG-042'}


def test_unknown_index() -> None:
    assert findings("""
        i=0 if flag else key
        [asyncio.run,safe][i](work())
        """) == set()


def test_unknown_index_review() -> None:
    assert findings("""
        i=0 if flag else key
        [asyncio.run,safe][i](work())
        """, review=True) == {'CG-038'}


def test_negative_local() -> None:
    assert findings("""
        i=-1
        [safe,asyncio.run][i](work())
        """) == {'CG-037'}


def test_boolean_index() -> None:
    assert findings("""
        i=True
        [safe,asyncio.run][i](work())
        """) == {'CG-037'}


def test_invalid_index_never_proves_unsafe_choice() -> None:
    assert findings("""
        i=0 if flag else 99
        [asyncio.run,safe][i](work())
        """) == set()


def test_inline_index() -> None:
    assert findings("""
        [asyncio.run,safe][0 if flag else -2](work())
        """) == {'CG-037'}
