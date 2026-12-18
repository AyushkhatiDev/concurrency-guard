"""Controls for nested flow, external writes, and callback choice inference."""
import ast
from pathlib import Path
from tempfile import TemporaryDirectory
from textwrap import dedent, indent

from concurrency_guard.callback_choices import candidates
from concurrency_guard.config import CGuardConfig
from concurrency_guard.engine import scan_project_parallel
from concurrency_guard.scanner.ast_rules import scan_source_code


def findings(body: str, review: bool = False) -> set[str]:
    code = "import asyncio, functools\nasync def job(flag, key):\n" + indent(dedent(body), "    ")
    return {f.rule_id for f in scan_source_code(code, config=CGuardConfig(review_dispatch=review))}


def test_nested_final() -> None:
    assert findings("""
        for i in range(32):
            for j in range(64): key="run"
        getattr(asyncio,key)(work())
        """) == {'CG-037'}


def test_nested_final_safe() -> None:
    assert findings("""
        key="run"
        for i in range(32):
            for j in range(64): key="sleep"
        getattr(asyncio,key)(work())
        """) == set()


def test_empty_outer() -> None:
    assert findings("""
        for i in range(0):
            for j in range(4000): asyncio.run(work())
        """) == set()


def test_discard_over_budget_prefix() -> None:
    body = 'for k in ["run","sleep"]:\n    for n in range(2500): getattr(asyncio,k)(work())'
    assert not findings(body)


def test_large_range() -> None:
    assert findings("""
        for i in range(1000000000,-1,-1): pass
        [asyncio.run,safe][i](work())
        """) == {'CG-037'}


def test_late_guard() -> None:
    assert findings("""
        key="sleep"
        for i in range(500):
            if i==499: key="run"
        getattr(asyncio,key)(work())
        """) == {'CG-037'}


def test_late_guard_absent() -> None:
    assert findings("""
        key="sleep"
        for i in range(500):
            if i==500: key="run"
        getattr(asyncio,key)(work())
        """) == set()


def test_descending_negative() -> None:
    assert findings("""
        key="sleep"
        for i in range(300,-2,-1):
            if i==-1: key="run"
        getattr(asyncio,key)(work())
        """) == {'CG-037'}


def test_threshold() -> None:
    assert findings("""
        for i in range(301):
            if i>=300: key="run"
            else: key="sleep"
        getattr(asyncio,key)(work())
        """) == {'CG-037'}


def test_empty_zip() -> None:
    assert findings("""
        for item in zip([],things): asyncio.run(work())
        """) == set()


def test_empty_enumerate() -> None:
    assert findings("""
        for i,k in enumerate([]): asyncio.create_task(work())
        """) == set()


def test_empty_reversed() -> None:
    assert findings("""
        for k in reversed(range(0)): asyncio.run(work())
        """) == set()


def test_shadowed_zip() -> None:
    assert findings("""
        zip=other
        for item in zip([],things): asyncio.run(work())
        """) == {'CG-037'}


def test_empty_comp() -> None:
    assert findings("""
        [asyncio.run(work()) for k in range(0)]
        """) == set()


def test_branch_escape() -> None:
    assert findings("""
        d={"go":asyncio.run}
        if flag: opaque(d)
        d["go"](work())
        """, review=True) == {'CG-038'}


def test_unknown_branch_is_not_proof() -> None:
    assert findings("""
        d={"go":asyncio.run}
        if flag: opaque(d)
        d["go"](work())
        """) == set()


def test_unreachable_escape() -> None:
    assert findings("""
        d={"go":asyncio.run}
        if False: opaque(d)
        d["go"](work())
        """) == {'CG-037'}


def test_writer_update() -> None:
    assert findings("""
        def install(routes): routes.update(go=asyncio.run)
        d={}
        install(d)
        d["go"](work())
        """) == {'CG-037'}


def test_writer_clear() -> None:
    assert findings("""
        def install(routes): routes.clear()
        d={"go":safe}
        install(d)
        d.get("go",asyncio.run)(work())
        """) == {'CG-037'}


def test_writer_docstring() -> None:
    assert findings("""
        def install(routes):
            "Registration."
            routes.update({"go":asyncio.run})
        d={}
        install(d)
        d["go"](work())
        """) == {'CG-037'}


def test_writer_setdefault() -> None:
    assert findings("""
        def install(routes): routes.setdefault("go",asyncio.run)
        d={}
        install(d)
        d["go"](work())
        """) == {'CG-037'}


def test_writer_setdefault_preexisting() -> None:
    assert findings("""
        def install(routes): routes.setdefault("go",asyncio.run)
        d={"go":safe}
        install(d)
        d["go"](work())
        """) == set()


def test_writer_pop() -> None:
    assert findings("""
        def install(routes): routes.pop("go")
        d={"go":safe}
        install(d)
        d.get("go",asyncio.run)(work())
        """) == {'CG-037'}


def test_writer_delete() -> None:
    assert findings("""
        def setup(routes): del routes["stay"]
        d={"go":asyncio.run,"stay":safe}
        setup(d)
        d[key](work())
        """) == {'CG-037'}


def test_unsupported_suffix_discards_snapshot() -> None:
    assert findings("""
        def setup(d):
            d.update(go=asyncio.run)
            opaque(d)
        d={}
        setup(d)
        d["go"](work())
        """) == set()


def test_module_writer() -> None:
    with TemporaryDirectory() as folder:
        root = Path(folder)
        helper, app = root / "handlers.py", root / "app.py"
        helper.write_text('import asyncio\ndef install(routes): routes.update(go=asyncio.run)\n')
        app.write_text('import handlers as h\nasync def job():\n    d={}\n    h.install(d)\n    d["go"](work())\n')
        issues = scan_project_parallel([helper, app], roots=[root], jobs=1)
        assert any(f.rule_id == "CG-037" for f in issues)


def test_class_writer_is_not_module_writer() -> None:
    with TemporaryDirectory() as folder:
        root = Path(folder)
        helper, app = root / "handlers.py", root / "app.py"
        helper.write_text('import asyncio\nclass Plugin: pass\ndef install(routes): routes.update(go=asyncio.run)\n')
        app.write_text('from handlers import Plugin as h\nasync def job():\n    d={}\n    h.install(d)\n    d["go"](work())\n')
        issues = scan_project_parallel([helper, app], roots=[root], jobs=1)
        assert not any(f.rule_id == "CG-037" for f in issues)


def test_module_forwarder() -> None:
    with TemporaryDirectory() as folder:
        root = Path(folder)
        helper, app = root / "handlers.py", root / "app.py"
        helper.write_text('import asyncio\ndef pick(): return asyncio.run\n')
        app.write_text('import handlers as h\nasync def job():\n    h.pick()(work())\n')
        issues = scan_project_parallel([helper, app], roots=[root], jobs=1)
        assert any(f.rule_id == "CG-037" for f in issues)


def test_mixed_hook() -> None:
    assert findings("""
        import atexit
        async def close(): pass
        atexit.register(close if flag else safe)
        """, review=True) == {'CG-042'}


def test_list_choice() -> None:
    assert findings("""
        import atexit
        async def close(): pass
        atexit.register([safe, close][key])
        """, review=True) == {'CG-042'}


def test_dict_choice() -> None:
    assert findings("""
        import atexit
        async def close(): pass
        atexit.register({"a":close,"b":safe}[key])
        """, review=True) == {'CG-042'}


def test_overwritten_choice() -> None:
    assert findings("""
        import atexit
        async def close(): pass
        atexit.register({"a":close,"a":safe,"b":other}[key])
        """, review=True) == set()


def test_timed_choice() -> None:
    assert findings("""
        import atexit
        async def close(): pass
        asyncio.get_running_loop().call_later(1,close if flag else safe)
        """, review=True) == {'CG-042'}


def test_response_choice() -> None:
    assert findings("""
        import atexit
        async def close(): pass
        import requests
        requests.get(url,hooks={"response":[safe,close if flag else safe]})
        """, review=True) == {"CG-025", "CG-042"}


def test_saved_choice() -> None:
    assert findings("""
        import atexit
        async def close(): pass
        cb=close if flag else safe
        asyncio.get_running_loop().call_soon(cb)
        """, review=True) == {'CG-042'}


def test_typed_choice() -> None:
    assert findings("""
        import atexit
        async def close(): pass
        cb: Handler = close if flag else safe
        atexit.register(cb)
        """, review=True) == {'CG-042'}


def test_branch_choice() -> None:
    assert findings("""
        import atexit
        async def close(): pass
        if flag: cb=close
        else: cb=safe
        atexit.register(cb)
        """, review=True) == {'CG-042'}


def test_default_choice() -> None:
    assert findings("""
        import atexit
        async def close(): pass
        atexit.register(close if flag else safe)
        """) == set()


def test_safe_choice() -> None:
    assert findings("""
        import atexit
        async def close(): pass
        cb=close if flag else safe
        cb=safe
        atexit.register(cb)
        atexit.register(close if False else safe)
        atexit.register({"a":close,**hooks}[key])
        """, review=True) == set()


def test_typed_branch() -> None:
    assert findings("""
        import atexit
        async def close(): pass
        if flag: cb: Handler=close
        else: cb=safe
        atexit.register(cb)
        """, review=True) == {'CG-042'}


def test_callback_worklist_exact_limit() -> None:
    # Outer selector + two lists + 61 leaves use exactly 64 visits.
    def tree(size: int) -> ast.expr:
        left = ",".join(["close"] * 32)
        right = ",".join(["safe"] * size)
        return ast.parse(f"[{left}][key] if flag else [{right}][key]", mode="eval").body

    assert len(candidates(tree(29))) == 61
    assert candidates(tree(30)) == []
