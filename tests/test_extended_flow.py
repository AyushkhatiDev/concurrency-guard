"""Mutable dispatch, iteration and callback controls."""
from pathlib import Path
from tempfile import TemporaryDirectory
from textwrap import dedent, indent

from concurrency_guard.config import CGuardConfig
from concurrency_guard.engine import scan_project_parallel
from concurrency_guard.scanner.ast_rules import scan_source_code


def findings(body: str, review: bool = False) -> set[str]:
    code = "import asyncio, functools\nasync def job(flag, key):\n" + indent(dedent(body), "    ")
    return {f.rule_id for f in scan_source_code(code, config=CGuardConfig(review_dispatch=review))}


def test_long_iteration() -> None:
    for size in (33, 128, 256):
        keys = ["sleep"] * (size - 1) + ["run"]
        assert findings(f"for key in {keys!r}: pass\ngetattr(asyncio,key)(work())") == {"CG-037"}


def test_nested_budget_discards_partial_proof() -> None:
    body = f'for k in {["run", "sleep"]!r}:\n    for n in {list(range(150))}: getattr(asyncio,k)(work())'
    assert not findings(body)


def test_previously_oversized_table() -> None:
    rows = "\n".join(f'd["{i}"]=asyncio.run' for i in range(33))
    assert findings('d={}\n' + rows + '\nd["0"](work())') == {"CG-037"}


def test_registration_matrix() -> None:
    rows = [(str(i), "safe") for i in range(255)] + [("go", "asyncio.run")]
    literal = ", ".join(f'("{k}", {v})' for k, v in rows)
    body = f'd={{}}\nfor key, fn in [{literal}]: d[key]=fn\nd["go"](work())'
    assert findings(body) == {"CG-037"}


def test_range_reverse() -> None:
    assert findings("""
        for i in range(40, -1, -1): pass
        [asyncio.run,safe][i](work())
        """) == {'CG-037'}


def test_range_empty() -> None:
    assert findings("""
        for i in range(0): asyncio.run(work())
        """) == set()


def test_range_shadow() -> None:
    assert findings("""
        range = provider
        for i in range(0): asyncio.run(work())
        """) == {'CG-037'}


def test_empty_negative_stride() -> None:
    assert findings("""
        for i in range(1,5,-1): asyncio.run(work())
        """) == set()


def test_empty_range_else() -> None:
    assert findings("""
        for i in range(2,2): pass
        else: asyncio.run(work())
        """) == {'CG-037'}


def test_range_excess_bound() -> None:
    assert findings("""
        for i in range(10**9): pass
        [asyncio.run,safe][i](work())
        """) == set()


def test_range_zero_step() -> None:
    assert findings("""
        for i in range(0,2,0): pass
        [asyncio.run,safe][i](work())
        """) == set()


def test_before_escape() -> None:
    assert findings("""
        d={"go":asyncio.run}
        d["go"](work())
        external(d)
        """) == {'CG-037'}


def test_after_unknown_call() -> None:
    assert findings("""
        d={"go":asyncio.run}
        external(d)
        d["go"](work())
        """) == set()


def test_after_keyword_escape() -> None:
    assert findings("""
        d={"go":asyncio.run}
        external(routes=d)
        d["go"](work())
        """) == set()


def test_opaque_review() -> None:
    assert findings("""
        d={"go":asyncio.run}
        external(d)
        d["go"](work())
        """, review=True) == {'CG-038'}


def test_fresh_table_after_escape() -> None:
    assert findings("""
        d={"go":safe}
        external(d)
        d={"go":asyncio.run}
        d["go"](work())
        """) == {'CG-037'}


def test_writer() -> None:
    assert findings("""
        def install(routes): routes["go"]=asyncio.run
        d={}
        install(d)
        d["go"](work())
        """) == {'CG-037'}


def test_imported_writer() -> None:

    with TemporaryDirectory() as folder:
        root = Path(folder)
        helper, app = root / "handlers.py", root / "app.py"
        helper.write_text('import asyncio\ndef install(routes): routes["go"]=asyncio.run\n')
        app.write_text('from handlers import install as setup\nasync def job():\n    d={}\n    setup(d)\n    d["go"](work())\n')
        issues = scan_project_parallel([helper, app], roots=[root], jobs=1)
        assert any(f.rule_id == "CG-037" for f in issues)


def test_keyword_writer() -> None:
    assert findings("""
        def install(routes): routes["go"]=asyncio.run
        d={}
        install(routes=d)
        d["go"](work())
        """) == {'CG-037'}


def test_captured_shadow() -> None:
    assert findings("""
        asyncio=service
        def install(routes): routes["go"]=asyncio.run
        d={}
        install(d)
        d["go"](work())
        """) == set()


def test_helper_replaces_unsafe() -> None:
    assert findings("""
        def install(routes): routes["go"]=safe
        d={"go":asyncio.run}
        install(d)
        d["go"](work())
        """) == set()


def test_decorated_writer() -> None:
    assert findings("""
        @wrap
        def install(routes): routes["go"]=asyncio.run
        d={}
        install(d)
        d["go"](work())
        """) == set()


def test_async_writer() -> None:
    assert findings("""
        async def install(routes): routes["go"]=asyncio.run
        d={}
        install(d)
        d["go"](work())
        """) == {'CG-035'}


def test_unsupported_writer_suffix() -> None:
    assert findings("""
        def install(routes):
            routes["go"]=asyncio.run
            configure(routes)
        d={}
        install(d)
        d["go"](work())
        """) == set()


def test_opaque_review_no_risky_target() -> None:
    assert findings("""
        d={"go":safe}
        external(d)
        d["go"](work())
        """) == set()


def test_sqlalchemy() -> None:
    assert findings("""
        from sqlalchemy import event
        async def handler(a,b): pass
        event.listen(engine,"connect",handler)
        """) == {'CG-041'}


def test_exit_hook() -> None:
    assert findings("""
        from atexit import register as bind
        async def handler(): pass
        bind(handler)
        """) == {'CG-041'}


def test_signal_handler() -> None:
    assert findings("""
        import signal
        async def handler(signum,frame): pass
        signal.signal(signal.SIGTERM,handler)
        """) == {'CG-041'}


def test_finalizer() -> None:
    assert findings("""
        from weakref import finalize
        async def cleanup(): pass
        finalize(obj,cleanup)
        """) == {'CG-041'}


def test_timer() -> None:
    assert findings("""
        import threading
        async def tick(): pass
        threading.Timer(1,function=tick)
        """) == {'CG-041'}


def test_thread() -> None:
    assert findings("""
        from threading import Thread
        async def tick(): pass
        Thread(target=tick)
        """) == {'CG-041'}


def test_requests_response() -> None:
    assert findings("""
        import requests
        async def fn(response,**kwargs): pass
        requests.get(url,hooks={"response":fn})
        """) == {'CG-025', 'CG-041'}


def test_requests_many() -> None:
    assert findings("""
        from requests import post
        async def fn(response,**kwargs): pass
        post(url,hooks={"response":[safe,fn]})
        """) == {'CG-025', 'CG-041'}


def test_partial_hook() -> None:
    assert findings("""
        import atexit
        async def cleanup(obj): pass
        atexit.register(functools.partial(cleanup,obj))
        """) == {'CG-041'}


def test_dead_hook() -> None:
    assert findings("""
        import atexit
        async def fn(): pass
        False and atexit.register(fn)
        """) == set()


def test_unconfirmed_api() -> None:
    assert findings("""
        async def fn(): pass
        atexit.register(fn)
        """) == set()


def test_async_aware_hooks() -> None:
    assert findings("""
        import httpx
        async def fn(response): pass
        httpx.AsyncClient(event_hooks={"response":[fn]})
        """) == set()


def test_shadowed_listener() -> None:
    assert findings("""
        from sqlalchemy import event
        async def fn(): pass
        event=provider
        event.listen(obj,"go",fn)
        """) == set()


def test_custom_method_name() -> None:
    assert findings("""
        async def fn(): pass
        other.listen(obj,"go",fn)
        """) == set()


def test_decorated_handler() -> None:
    assert findings("""
        import atexit
        @syncify
        async def fn(): pass
        atexit.register(fn)
        """) == set()


def test_keyword_sqlalchemy() -> None:
    assert findings("""
        from sqlalchemy.event import listen as bind
        async def fn(a,b): pass
        bind(target=engine,identifier="connect",fn=fn)
        """) == {'CG-041'}


def test_starred_handler() -> None:
    assert findings("""
        from sqlalchemy.event import listen
        async def fn(a,b): pass
        listen(*args,fn)
        """) == set()


def test_done_cb() -> None:
    assert findings("""
        async def done(f): pass
        t=asyncio.create_task(work())
        t.add_done_callback(done)
        """) == {'CG-040'}


def test_before_future() -> None:
    assert findings("""
        async def done(f): pass
        t.add_done_callback(done)
        t=asyncio.Future()
        """) == set()


def test_opaque_future() -> None:
    assert findings("""
        async def done(f): pass
        t=provider.create_task(work())
        t.add_done_callback(done)
        """) == set()


def test_wrong_completion_arity() -> None:
    assert findings("""
        async def done(): pass
        t=asyncio.Future()
        t.add_done_callback(done)
        """) == set()


def test_overwritten_future() -> None:
    assert findings("""
        async def done(f): pass
        t=asyncio.Future()
        t=service
        t.add_done_callback(done)
        """) == set()


def test_inline_future() -> None:
    assert findings("""
        async def done(f): pass
        asyncio.get_running_loop().create_future().add_done_callback(done)
        """) == {'CG-040'}


def test_enumerated() -> None:
    assert findings("""
        for i, fn in enumerate([safe,asyncio.run],5): pass
        fn(work())
        """) == {'CG-037'}


def test_zip_registration() -> None:
    assert findings("""
        d={}
        for k, fn in zip(["go","stay"], [asyncio.run]): d[k]=fn
        d["go"](work())
        """) == {'CG-037'}


def test_reversed_loop() -> None:
    assert findings("""
        for key in reversed(["run","sleep"]): pass
        getattr(asyncio,key)(work())
        """) == {'CG-037'}


def test_shadowed_reversed() -> None:
    assert findings("""
        reversed=other
        for key in reversed(["run","sleep"]): pass
        getattr(asyncio,key)(work())
        """) == set()


def test_shadowed_zip() -> None:
    assert findings("""
        zip=other
        for k,fn in zip(["go"], [asyncio.run]): pass
        fn(work())
        """) == set()


def test_ensure_future() -> None:
    assert findings("""
        async def finish(f): pass
        t=asyncio.ensure_future(work())
        t.add_done_callback(finish)
        """) == {'CG-040'}
