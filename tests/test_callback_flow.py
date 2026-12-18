"""Mutable dispatch, iteration and callback controls."""
from textwrap import dedent, indent

from concurrency_guard.config import CGuardConfig
from concurrency_guard.lsp import diagnostic_to_dict, finding_to_diagnostic
from concurrency_guard.sarif import findings_to_sarif
from concurrency_guard.scanner.ast_rules import scan_source_code


def findings(body: str, review: bool = False) -> set[str]:
    code = "import asyncio, functools\nasync def job(flag, key):\n" + indent(dedent(body), "    ")
    return {f.rule_id for f in scan_source_code(code, config=CGuardConfig(review_dispatch=review))}


def test_empty_for() -> None:
    assert findings("""
        for item in []: asyncio.run(work())
        """) == set()


def test_empty_nested() -> None:
    assert findings("""
        [asyncio.run(work()) for k in things for x in ()]
        """) == set()


def test_empty_else() -> None:
    assert findings("""
        for item in {}: pass
        else: asyncio.run(work())
        """) == {'CG-037'}


def test_empty_exit() -> None:
    assert findings("""
        for item in "": pass
        else: return
        asyncio.create_task(work())
        """) == set()


def test_insert() -> None:
    assert findings("""
        d={}
        d["go"]=asyncio.run
        d["go"](work())
        """) == {'CG-037'}


def test_oversized() -> None:
    assert findings("""
        d={}
        d["0"]=asyncio.run
        d["1"]=asyncio.run
        d["2"]=asyncio.run
        d["3"]=asyncio.run
        d["4"]=asyncio.run
        d["5"]=asyncio.run
        d["6"]=asyncio.run
        d["7"]=asyncio.run
        d["8"]=asyncio.run
        d["9"]=asyncio.run
        d["10"]=asyncio.run
        d["11"]=asyncio.run
        d["12"]=asyncio.run
        d["13"]=asyncio.run
        d["14"]=asyncio.run
        d["15"]=asyncio.run
        d["16"]=asyncio.run
        d["17"]=asyncio.run
        d["18"]=asyncio.run
        d["19"]=asyncio.run
        d["20"]=asyncio.run
        d["21"]=asyncio.run
        d["22"]=asyncio.run
        d["23"]=asyncio.run
        d["24"]=asyncio.run
        d["25"]=asyncio.run
        d["26"]=asyncio.run
        d["27"]=asyncio.run
        d["28"]=asyncio.run
        d["29"]=asyncio.run
        d["30"]=asyncio.run
        d["31"]=asyncio.run
        d["32"]=asyncio.run
        d["0"](work())
        """) == set()


def test_unknown_write() -> None:
    assert findings("""
        d={"go":asyncio.run}
        d[key]=safe
        d["go"](work())
        """) == set()


def test_prior_launch() -> None:
    assert findings("""
        d={"a":asyncio.create_task}
        d["a"](work())
        d["a"]=safe
        """) == {'CG-026'}


def test_deletion() -> None:
    assert findings("""
        d={"go":safe}
        del d["go"]
        d.get("go",asyncio.run)(work())
        """) == {'CG-037'}


def test_clear() -> None:
    assert findings("""
        d={"a":safe}
        d.clear()
        d.get("a",asyncio.run)(work())
        """) == {'CG-037'}


def test_update() -> None:
    assert findings("""
        d={"go":safe}
        d.update({"go":asyncio.run})
        d["go"](work())
        """) == {'CG-037'}


def test_update_kw() -> None:
    assert findings("""
        d={}
        d.update({"go":safe},go=asyncio.run)
        d["go"](work())
        """) == {'CG-037'}


def test_pop() -> None:
    assert findings("""
        d={"a":safe,"b":asyncio.run}
        d.pop("a")
        d[key](work())
        """) == {'CG-037'}


def test_setdefault() -> None:
    assert findings("""
        d={}
        d.setdefault("go",asyncio.run)
        d["go"](work())
        """) == {'CG-037'}


def test_existing_default() -> None:
    assert findings("""
        d={"go":safe}
        d.setdefault("go",asyncio.run)
        d["go"](work())
        """) == set()


def test_opaque_update() -> None:
    assert findings("""
        d={"go":asyncio.run}
        d.update(external)
        d["go"](work())
        """) == set()


def test_escape() -> None:
    assert findings("""
        d={}
        d["go"]=asyncio.run
        configure(d)
        d["go"](work())
        """) == set()


def test_branch_targets() -> None:
    assert findings("""
        d={"go":safe}
        if flag: d["go"]=asyncio.run
        d["go"](work())
        """, review=True) == {'CG-038'}


def test_branch_not_proof() -> None:
    assert findings("""
        d={"go":safe}
        if flag: d["go"]=asyncio.run
        d["go"](work())
        """) == set()


def test_preserved_entry() -> None:
    assert findings("""
        d={"go":asyncio.run,"stay":safe}
        if flag: d["stay"]=asyncio.run
        d["go"](work())
        """) == {'CG-037'}


def test_union_patch() -> None:
    assert findings("""
        d={"go":safe}
        d |= {"go":asyncio.run}
        d["go"](work())
        """) == {'CG-037'}


def test_union_lookup() -> None:
    assert findings("""
        ({"go":safe} | {"go":asyncio.run})["go"](work())
        """) == {'CG-037'}


def test_expanded_literal() -> None:
    assert findings("""
        d={"go":safe, **{"go":asyncio.run}}
        d["go"](work())
        """) == {'CG-037'}


def test_literal_loop() -> None:
    assert findings("""
        for key in ["run"]: getattr(asyncio,key)(work())
        """) == {'CG-037'}


def test_last_value() -> None:
    assert findings("""
        for key in ["sleep","run"]: pass
        getattr(asyncio,key)(work())
        """) == {'CG-037'}


def test_last_safe() -> None:
    assert findings("""
        for key in ["run","sleep"]: pass
        getattr(asyncio,key)(work())
        """) == set()


def test_mixed_iteration() -> None:
    assert findings("""
        for key in ("run","sleep"): getattr(asyncio,key)(work())
        """, review=True) == {'CG-038'}


def test_loop_table() -> None:
    assert findings("""
        d={}
        for fn in [safe,asyncio.run]: d["go"]=fn
        d["go"](work())
        """) == {'CG-037'}


def test_pre_eval() -> None:
    assert findings("""
        key="run"
        for key in ["sleep", key]: pass
        getattr(asyncio,key)(work())
        """) == {'CG-037'}


def test_unknown_guard() -> None:
    assert findings("""
        for key in items:
            if key=="run": getattr(asyncio,key)(work())
        """) == {'CG-037'}


def test_unknown_overwrite() -> None:
    assert findings("""
        d={"go":asyncio.run}
        for item in items: d["go"]=item
        d["go"](work())
        """) == set()


def test_async_for() -> None:
    assert findings("""
        async for key in items:
            if key=="run": getattr(asyncio,key)(work())
        """) == {'CG-037'}


def test_while_guard() -> None:
    assert findings("""
        while key=="run":
            getattr(asyncio,key)(work())
            break
        """) == {'CG-037'}


def test_continue_guard() -> None:
    assert findings("""
        for key in items:
            if key!="run": continue
            getattr(asyncio,key)(work())
        """) == {'CG-037'}


def test_else_assign() -> None:
    assert findings("""
        for k in []: pass
        else: key="run"
        getattr(asyncio,key)(work())
        """) == {'CG-037'}


def test_bound_partial() -> None:
    assert findings("""
        start=functools.partial(asyncio.run,work())
        start()
        """) == {'CG-037'}


def test_unused_partial() -> None:
    assert findings("""
        start=functools.partial(asyncio.run,work())
        """) == set()


def test_soon() -> None:
    assert findings("""
        async def work(): pass
        asyncio.get_running_loop().call_soon(work)
        """) == {'CG-040'}


def test_call_later() -> None:
    assert findings("""
        async def work(x): pass
        loop=asyncio.get_running_loop()
        loop.call_later(1, work, 1)
        """) == {'CG-040'}


def test_call_at() -> None:
    assert findings("""
        async def work(x): pass
        loop=asyncio.get_running_loop()
        loop.call_at(deadline, work, 1)
        """) == {'CG-040'}


def test_call_soon_threadsafe() -> None:
    assert findings("""
        async def work(x): pass
        loop=asyncio.get_running_loop()
        loop.call_soon_threadsafe(work, 1)
        """) == {'CG-040'}


def test_partial_cb() -> None:
    assert findings("""
        async def work(x): pass
        asyncio.get_running_loop().call_soon(functools.partial(work, 3))
        """) == {'CG-040'}


def test_runner_cb() -> None:
    assert findings("""
        asyncio.get_running_loop().call_soon(asyncio.run,work())
        """) == {'CG-040'}


def test_saved_soon() -> None:
    assert findings("""
        async def work(): pass
        later=asyncio.get_running_loop().call_later
        later(1,work)
        """) == {'CG-040'}


def test_short_circuit() -> None:
    assert findings("""
        async def work(): pass
        False and asyncio.get_running_loop().call_soon(work)
        """) == set()


def test_opaque_partial() -> None:
    assert findings("""
        async def work(): pass
        asyncio.get_running_loop().call_soon(functools.partial(work,*args))
        """) == set()


def test_sync_callback() -> None:
    assert findings("""
        def work(): pass
        asyncio.get_running_loop().call_soon(work)
        """) == set()


def test_decorated() -> None:
    assert findings("""
        @decorate
        async def work(): pass
        asyncio.get_running_loop().call_soon(work)
        """) == set()


def test_mismatch() -> None:
    assert findings("""
        async def work(x): pass
        asyncio.get_running_loop().call_soon(work)
        """) == set()


def test_shadow() -> None:
    assert findings("""
        async def work(): pass
        work = safe
        asyncio.get_running_loop().call_soon(work)
        """) == set()


def test_owned() -> None:
    assert findings("""
        async def work(): pass
        framework.call_soon(work)
        """) == set()


def test_lambda_delay() -> None:
    assert findings("""
        async def work(): pass
        later = lambda: asyncio.get_running_loop().call_soon(work)
        """) == set()


def test_async_generator() -> None:
    assert findings("""
        async def stream(): yield 1
        asyncio.get_running_loop().call_soon(stream)
        """) == set()


def test_cb_alias() -> None:
    assert findings("""
        async def work(): pass
        alias = work
        loop=asyncio.get_running_loop()
        loop.call_soon(alias)
        """) == {'CG-040'}


def test_callback_kw() -> None:
    assert findings("""
        async def work(): pass
        asyncio.get_running_loop().call_soon(callback=work)
        """) == {'CG-040'}


def test_invoke() -> None:
    assert findings("""
        def invoke(fn): fn(work())
        invoke(asyncio.run)
        """) == {'CG-037'}


def test_only_return() -> None:
    assert findings("""
        def store(fn): return fn
        store(asyncio.run)
        """) == set()


def test_worker_thread() -> None:
    assert findings("""
        def invoke(fn): return executor.submit(fn,work())
        invoke(asyncio.run)
        """) == set()


def test_mapping_capture() -> None:
    assert findings("""
        start=asyncio.run
        match options:
            case {"handler": start}: start(work())
        """) == set()


def test_import_alias() -> None:
    assert findings("""
        start=asyncio.run
        from framework import start
        start(work())
        """) == set()


def test_local_replacement() -> None:
    assert findings("""
        start=asyncio.run
        def start(c): pass
        start(work())
        """) == set()


def test_later_wrapper() -> None:
    assert findings("""
        invoke(asyncio.run)
        def invoke(fn): return fn(work())
        """) == set()


def test_star_unresolved() -> None:
    assert findings("""
        def invoke(fn): return fn(*args)
        invoke(asyncio.run)
        """) == set()


def test_lambda_forward() -> None:
    assert findings("""
        (lambda fn: fn(work()))(asyncio.run)
        """) == {'CG-037'}


def test_registration_pairs() -> None:
    assert findings("""
        routes={}
        for key, fn in [("a",safe),("b",asyncio.run)]: routes[key]=fn
        routes["b"](work())
        """) == {'CG-037'}


def test_callback_reporting() -> None:
    source = "import asyncio\nasync def work(): pass\ndef register(): asyncio.get_event_loop().call_soon(work)"
    result, = scan_source_code(source, filename="service.py")
    assert result.rule_id == "CG-040"
    assert [step.line for step in result.evidence] == [2, 3]
    sarif = findings_to_sarif([result])
    assert sarif["runs"][0]["results"][0]["codeFlows"]
    diagnostic = diagnostic_to_dict(finding_to_diagnostic(result, source.splitlines(), "file:///service.py"))
    assert diagnostic["relatedInformation"]


def test_empty_mapping() -> None:
    assert findings("""
        key="run"
        for key in {}: pass
        getattr(asyncio,key)(work())
        """) == {'CG-037'}
