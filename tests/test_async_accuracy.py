"""Behavioral regression cases for async rule precision."""

from concurrency_guard.scanner.ast_rules import scan_source_code


def reports(rule: str, source: str) -> bool:
    preamble = "import asyncio\nfrom sqlalchemy.ext.asyncio import AsyncSession\n"
    return any(f.rule_id == rule for f in scan_source_code(preamble + source))


def test_parameter_shadows_asyncio() -> None:
    assert not reports('CG-031', 'async def job(db: AsyncSession, asyncio):\n    await asyncio.gather(f(db), g(db))')
    assert reports('CG-031', 'async def job(db: AsyncSession):\n    await asyncio.gather(f(db), g(db))')


def test_local_rebinding_masks_gather() -> None:
    assert not reports('CG-031', 'async def job(db: AsyncSession):\n    asyncio = backend\n    await asyncio.gather(f(db), g(db))')


def test_nested_definition_shadows_import() -> None:
    assert not reports('CG-031', 'async def job(db: AsyncSession):\n    class asyncio: pass\n    await asyncio.gather(f(db), g(db))')


def test_handler_name_shadows_module() -> None:
    assert not reports('CG-031', 'async def job(db: AsyncSession):\n    try: await f()\n    except Exception as asyncio:\n        await asyncio.gather(f(db), g(db))')


def test_function_local_gather_import() -> None:
    assert reports('CG-031', 'async def job(db: AsyncSession):\n    from asyncio import gather as together\n    await together(f(db), g(db))')
    assert not reports('CG-031', 'async def job(db: AsyncSession):\n    from foreign import gather as together\n    await together(f(db), g(db))')


def test_match_capture_shadows_module() -> None:
    import sys

    if sys.version_info >= (3, 10):
        assert not reports("CG-031", "async def job(db: AsyncSession):\n    match obj:\n        case asyncio: await asyncio.gather(a(db), b(db))")


def test_module_definition_masks_cancelled_error() -> None:
    assert not reports('CG-033', 'class CancelledError(Exception): pass\nasync def job(db: AsyncSession):\n    try: await work()\n    except CancelledError:\n        pass')


def test_dotted_asyncio_import() -> None:
    assert reports('CG-031', 'import asyncio.tasks\nasync def job(db: AsyncSession):\n    await asyncio.gather(f(db), g(db))')
    assert not reports('CG-031', 'import foreign as asyncio\nasync def job(db: AsyncSession):\n    await asyncio.gather(f(db), g(db))')


def test_local_import_restores_module() -> None:
    assert reports('CG-031', 'asyncio = foreign\nasync def job(db: AsyncSession):\n    import asyncio\n    await asyncio.gather(f(db), g(db))')


def test_comprehension_does_not_leak() -> None:
    assert reports('CG-031', 'values = [asyncio for asyncio in providers]\nasync def job(db: AsyncSession):\n    await asyncio.gather(f(db), g(db))')


def test_conditional_import_is_ambiguous() -> None:
    assert not reports('CG-031', 'async def job(db: AsyncSession):\n    if flag:\n        from alternate import gather as launch\n    else:\n        from asyncio import gather as launch\n    await launch(a(db), b(db))')


def test_nested_import_is_isolated() -> None:
    assert reports('CG-031', 'async def job(db: AsyncSession):\n    def helper():\n        import other as asyncio\n    await asyncio.gather(f(db), g(db))')


def test_keyword_only_exception_class() -> None:
    assert not reports('CG-033', 'async def job(*, CancelledError):\n    try: await work()\n    except CancelledError:\n        pass')


def test_function_local_exception_import() -> None:
    assert reports('CG-033', 'async def job(db: AsyncSession):\n    from asyncio.exceptions import CancelledError as Stop\n    try: await work()\n    except Stop: pass')


def test_stored_coroutines_share_session() -> None:
    assert reports('CG-031', 'async def job(db: AsyncSession):\n    a = f(db)\n    b = g(db)\n    await asyncio.gather(a,b)')
    assert not reports('CG-031', 'async def job(db: AsyncSession):\n    a = f(db)\n    b = g(AsyncSession())\n    await asyncio.gather(a,b)')


def test_stored_call_snapshots_arguments() -> None:
    assert reports('CG-031', 'async def job(db: AsyncSession):\n    a = f(db)\n    old = db\n    db = AsyncSession()\n    await asyncio.gather(a, g(old))')
    assert not reports('CG-031', 'async def job(db: AsyncSession):\n    a = f(db)\n    db = AsyncSession()\n    await asyncio.gather(a, g(db))')


def test_gather_deduplicates_coroutine() -> None:
    assert not reports('CG-031', 'async def job(db: AsyncSession):\n    a = f(db)\n    b = a\n    await asyncio.gather(a, b)')


def test_detached_stored_coroutine() -> None:
    assert reports('CG-034', 'async def job(db: AsyncSession):\n    async with AsyncSession() as db:\n        work = f(db)\n        asyncio.create_task(work)')


def test_task_join_via_alias() -> None:
    assert not reports('CG-034', 'async def job(db: AsyncSession):\n    async with AsyncSession() as db:\n        task = asyncio.create_task(f(db))\n        alias = task\n        await alias')
    assert reports('CG-034', 'async def job(db: AsyncSession):\n    async with AsyncSession() as db:\n        task = asyncio.create_task(f(db))\n        alias = task\n        alias = other\n        await alias')


def test_task_alias_survives_original_overwrite() -> None:
    assert not reports('CG-034', 'async def job(db: AsyncSession):\n    async with AsyncSession() as db:\n        task = asyncio.create_task(f(db))\n        alias = task\n        task = other\n        await alias')


def test_branch_local_task_alias() -> None:
    assert reports('CG-034', 'async def job(db: AsyncSession):\n    async with AsyncSession() as db:\n        task = asyncio.create_task(f(db))\n        if flag:\n            alias = task\n        else:\n            alias = other\n        await alias')
    assert not reports('CG-034', 'async def job(db: AsyncSession):\n    async with AsyncSession() as db:\n        task = asyncio.create_task(f(db))\n        if flag:\n            alias = task\n        else:\n            alias = task\n        await alias')


def test_chained_task_launch_assignment() -> None:
    assert not reports('CG-034', 'async def job(db: AsyncSession):\n    async with AsyncSession() as db:\n        first = task = asyncio.create_task(f(db))\n        await first')


def test_task_annotation_preserves_join() -> None:
    assert not reports('CG-034', 'async def job(db: AsyncSession):\n    async with AsyncSession() as db:\n        task = asyncio.create_task(f(db))\n        task: object\n        await task')


def test_inline_gather_waits_for_all_results() -> None:
    assert not reports('CG-034', 'async def job(db: AsyncSession):\n    async with AsyncSession() as db:\n        await asyncio.gather(asyncio.create_task(f(db)), other(), return_exceptions=True)')
    assert reports('CG-034', 'async def job(db: AsyncSession):\n    async with AsyncSession() as db:\n        await asyncio.gather(asyncio.create_task(f(db)), other())')


def test_zero_trip_loop_retains_session() -> None:
    assert reports('CG-031', 'async def job(db: AsyncSession):\n    for db in rows: pass\n    await asyncio.gather(f(db), g(db))')


def test_exclusive_session_aliases() -> None:
    assert not reports('CG-031', 'async def job(db: AsyncSession):\n    other = AsyncSession()\n    if flag:\n        a, b = db, other\n    else:\n        a, b = other, db\n    await asyncio.gather(f(a),g(b))')


def test_branch_dependent_session_alias() -> None:
    assert reports('CG-031', 'async def job(db: AsyncSession):\n    if flag: alias = db\n    else: alias = AsyncSession()\n    await asyncio.gather(f(alias),g(db))')


def test_zero_trip_async_iteration() -> None:
    assert reports('CG-031', 'async def job(db: AsyncSession):\n    async for db in stream: pass\n    await asyncio.gather(f(db), g(db))')


def test_stored_coroutine_in_taskgroup() -> None:
    assert reports('CG-031', 'async def job(db: AsyncSession):\n    a = f(db)\n    b = g(db)\n    async with asyncio.TaskGroup() as group:\n        group.create_task(a)\n        group.create_task(b)')


def test_wait_timeout_alias() -> None:
    assert reports('CG-034', 'async def job(db: AsyncSession):\n    async with AsyncSession() as db:\n        task = asyncio.create_task(f(db))\n        alias = task\n        await asyncio.wait({alias}, timeout=1)')
    assert not reports('CG-034', 'async def job(db: AsyncSession):\n    async with AsyncSession() as db:\n        task = asyncio.create_task(f(db))\n        alias = task\n        await asyncio.wait({alias}, timeout=None)')


def test_partial_wait_alias() -> None:
    assert reports('CG-034', 'async def job(db: AsyncSession):\n    async with AsyncSession() as db:\n        task = asyncio.create_task(f(db))\n        alias = task\n        await asyncio.wait({alias, other}, return_when=asyncio.FIRST_COMPLETED)')


def test_stored_bound_session_method() -> None:
    assert reports('CG-031', 'async def job(db: AsyncSession):\n    a = db.execute(stmt)\n    b = db.flush()\n    await asyncio.gather(a,b)')


def test_stored_keyword_session() -> None:
    assert reports('CG-031', 'async def job(db: AsyncSession):\n    a = f(client=db)\n    b = g(client=db)\n    await asyncio.gather(a,b)')


def test_handler_walrus_replaces_exception() -> None:
    assert reports('CG-033', 'async def job(db: AsyncSession):\n    try: await work()\n    except asyncio.CancelledError as exc:\n        if (exc := ValueError()): pass\n        raise exc')
    assert not reports('CG-033', 'async def job(db: AsyncSession):\n    try: await work()\n    except asyncio.CancelledError as exc:\n        if (saved := exc): pass\n        raise saved')


def test_handler_assignment_expression_as_value() -> None:
    assert not reports('CG-033', 'async def job(db: AsyncSession):\n    try: await work()\n    except asyncio.CancelledError as exc:\n        saved = (alias := exc)\n        raise alias')


def test_handler_raises_assignment_value() -> None:
    assert not reports('CG-033', 'async def job(db: AsyncSession):\n    try: await work()\n    except asyncio.CancelledError as exc:\n        raise (saved := exc)')
    assert reports('CG-033', 'async def job(db: AsyncSession):\n    try: await work()\n    except asyncio.CancelledError as exc:\n        raise (exc := replacement)')


def test_handler_conditional_raise_value() -> None:
    assert not reports('CG-033', 'async def job(db: AsyncSession):\n    try: await work()\n    except asyncio.CancelledError as exc:\n        saved = exc\n        raise (exc if flag else saved)')
    assert reports('CG-033', 'async def job(db: AsyncSession):\n    try: await work()\n    except asyncio.CancelledError as exc:\n        raise (exc if flag else ValueError())')


def test_short_circuit_assignment_is_optional() -> None:
    assert reports('CG-033', 'async def job(db: AsyncSession):\n    try: await work()\n    except asyncio.CancelledError as exc:\n        if flag and (saved := exc): pass\n        raise saved')


def test_handler_call_argument_rebinding() -> None:
    assert reports('CG-033', 'async def job(db: AsyncSession):\n    try: await work()\n    except asyncio.CancelledError as exc:\n        log(value=(exc := other))\n        raise exc')
    assert not reports('CG-033', 'async def job(db: AsyncSession):\n    try: await work()\n    except asyncio.CancelledError as exc:\n        log(value=(alias := exc))\n        raise alias')


def test_lambda_defaults_execute_in_handler() -> None:
    assert reports('CG-033', 'async def job(db: AsyncSession):\n    try: await work()\n    except asyncio.CancelledError as exc:\n        callback = lambda x=(exc := other): x\n        raise exc')
    assert not reports('CG-033', 'async def job(db: AsyncSession):\n    try: await work()\n    except asyncio.CancelledError as exc:\n        callback = lambda: (exc := other)\n        raise exc')


def test_comprehension_conditional_exception_write() -> None:
    assert reports('CG-033', 'async def job(db: AsyncSession):\n    try: await work()\n    except asyncio.CancelledError as exc:\n        values = [(exc := other) for item in items]\n        raise exc')
    assert not reports('CG-033', 'async def job(db: AsyncSession):\n    try: await work()\n    except asyncio.CancelledError as exc:\n        values = ((exc := other) for item in items)\n        raise exc')


def test_handler_import_replaces_exception() -> None:
    assert reports('CG-033', 'async def job(db: AsyncSession):\n    try: await work()\n    except asyncio.CancelledError as exc:\n        import logging as exc\n        raise exc')


def test_local_definition_replaces_exception() -> None:
    assert reports('CG-033', 'async def job(db: AsyncSession):\n    try: await work()\n    except asyncio.CancelledError as exc:\n        class exc(Exception): pass\n        raise exc')


def test_context_expression_rebinds_exception() -> None:
    assert reports('CG-033', 'async def job(db: AsyncSession):\n    try: await work()\n    except asyncio.CancelledError as exc:\n        with cleanup(exc := other): pass\n        raise exc')


def test_assertion_interrupts_cancellation() -> None:
    assert reports('CG-033', 'async def job(db: AsyncSession):\n    try: await work()\n    except asyncio.CancelledError as exc:\n        assert False\n        raise')
    assert not reports('CG-033', 'async def job(db: AsyncSession):\n    try: await work()\n    except asyncio.CancelledError as exc:\n        assert True\n        raise')


def test_loop_target_overwrites_exception() -> None:
    assert reports('CG-033', 'async def job(db: AsyncSession):\n    try: await work()\n    except asyncio.CancelledError as exc:\n        for exc in errors: pass\n        raise exc')
    assert not reports('CG-033', 'async def job(db: AsyncSession):\n    try: await work()\n    except asyncio.CancelledError as exc:\n        for item in errors: pass\n        raise exc')


def test_match_subject_rebinds_exception() -> None:
    import sys

    if sys.version_info >= (3, 10):
        assert reports("CG-033", "async def f():\n    try: await work()\n    except asyncio.CancelledError as exc:\n        match (exc := other):\n            case _: raise exc")


def test_bare_raise_survives_alias_overwrite() -> None:
    assert not reports('CG-033', 'async def job(db: AsyncSession):\n    try: await work()\n    except asyncio.CancelledError as exc:\n        exc = replacement\n        raise')


def test_exception_chaining_does_not_propagate_original() -> None:
    assert reports('CG-033', 'async def job(db: AsyncSession):\n    try: await work()\n    except asyncio.CancelledError as exc:\n        raise ValueError() from exc')
    assert not reports('CG-033', 'async def job(db: AsyncSession):\n    try: await work()\n    except asyncio.CancelledError as exc:\n        raise exc from None')


def test_discarded_local_coroutine() -> None:
    assert reports('CG-035', 'async def work(): pass\nasync def job(db: AsyncSession):\n    work()')
    assert not reports('CG-035', 'async def work(): pass\nasync def job(db: AsyncSession):\n    await work()')


def test_async_generator_is_not_coroutine() -> None:
    assert not reports('CG-035', 'async def work(): yield 1\nasync def job(db: AsyncSession):\n    work()')
    assert reports('CG-035', 'async def work():\n    def child(): yield 1\nasync def job(db: AsyncSession):\n    work()')


def test_comprehension_walrus_masks_coroutine() -> None:
    assert not reports('CG-035', 'async def work(): pass\nasync def job(db: AsyncSession):\n    items = [(work := fn) for fn in items]\n    work()')


def test_global_coroutine_can_be_replaced() -> None:
    assert not reports('CG-035', 'async def work(): pass\ndef install():\n    global work\n    work = callback\nasync def job(db: AsyncSession):\n    work()')


def test_method_resolves_module_coroutine() -> None:
    assert reports('CG-035', 'async def work(): pass\nclass Handler:\n    async def run(self): work()')
    assert not reports('CG-035', 'class Handler:\n    async def work(self): pass\n    async def run(self): self.work()')


def test_dynamic_decorator_replaces_coroutine() -> None:
    assert not reports('CG-035', '@wrap\nasync def work(): pass\nasync def job(db: AsyncSession):\n    work()')


def test_wildcard_import_can_replace_coroutine() -> None:
    assert not reports('CG-035', 'async def work(): pass\nfrom adapter import *\nasync def job(db: AsyncSession):\n    work()')


def test_discarded_evidence_points_to_definition_and_call() -> None:
    source = "async def cleanup(): pass\nasync def job():\n    cleanup()"
    finding, = [f for f in scan_source_code(source, filename="job.py") if f.rule_id == "CG-035"]
    assert [(s.file, s.line, s.column) for s in finding.evidence] == [("job.py", 1, 0), ("job.py", 3, 4)]


def test_discarded_rule_guidance() -> None:
    from concurrency_guard.explain import explain_rule

    text = explain_rule("CG-035")
    assert all(term in text for term in ("CWE-252", "await flush()", "Autofix: manual"))


def test_returning_coroutine_transfers_ownership() -> None:
    assert not reports('CG-035', 'async def work(): pass\nasync def job(db: AsyncSession):\n    return work()')


def test_scheduler_consumes_coroutine() -> None:
    assert not reports('CG-035', 'async def work(): pass\nasync def job(db: AsyncSession):\n    asyncio.create_task(work())')


def test_yielding_coroutine_transfers_ownership() -> None:
    assert not reports('CG-035', 'async def work(): pass\nasync def job(db: AsyncSession):\n    yield work()')


def test_module_call_after_definition() -> None:
    assert reports('CG-035', 'async def work(): pass\nwork()')
    assert not reports('CG-035', 'work()\nasync def work(): pass\n')


def test_nested_coroutine_shadows_outer_sync() -> None:
    assert reports('CG-035', 'def work(): pass\nasync def job(db: AsyncSession):\n    async def work(): pass\n    work()')
    assert not reports('CG-035', 'async def work(): pass\nasync def job(db: AsyncSession):\n    def work(): pass\n    work()')


def test_explicit_call_consumption() -> None:
    assert not reports('CG-035', 'async def work(): pass\nasync def job(db: AsyncSession):\n    coro = work()\n    coro.close()')


def test_unreachable_discard_after_return() -> None:
    assert not reports('CG-035', 'async def work(): pass\nasync def job(db: AsyncSession):\n    return\n    work()')


def test_nested_worker_inherits_scheduler_alias() -> None:
    assert reports('CG-031', 'def outer():\n    from asyncio import gather as pair\n    async def job(db: AsyncSession):\n        await pair(f(db),g(db))')
    assert not reports('CG-031', 'def outer(asyncio):\n    async def job(db: AsyncSession):\n        await asyncio.gather(f(db),g(db))')


def test_literal_loop_trip_count() -> None:
    assert not reports('CG-031', 'async def job(db: AsyncSession):\n    for db in [other]: pass\n    await asyncio.gather(f(db), g(db))')
    assert reports('CG-031', 'async def job(db: AsyncSession):\n    for db in []: pass\n    await asyncio.gather(f(db), g(db))')


def test_unrelated_branches_do_not_exhaust_session_budget() -> None:
    assert reports('CG-031', 'async def job(db: AsyncSession):\n    if flag0: noise0 = 1\n    if flag1: noise1 = 1\n    if flag2: noise2 = 1\n    if flag3: noise3 = 1\n    if flag4: noise4 = 1\n    if flag5: noise5 = 1\n    if flag6: noise6 = 1\n    if flag7: noise7 = 1\n    if risky: source = db\n    else: source = other\n    a = source\n    await asyncio.gather(f(a),g(db))')


def test_session_instance_is_not_a_constructor() -> None:
    assert not reports('CG-031', 'async def job(db: AsyncSession):\n    value = db()\n    await asyncio.gather(f(value),g(value))')


def test_keyword_taskgroup_coroutines() -> None:
    assert reports('CG-031', 'async def job(db: AsyncSession):\n    async with asyncio.TaskGroup() as tg:\n        tg.create_task(coro=f(db))\n        tg.create_task(coro=g(db))')


def test_keyword_detached_coroutine() -> None:
    assert reports('CG-034', 'async def job(db: AsyncSession):\n    async with AsyncSession() as client:\n        asyncio.create_task(coro=f(client))')


def test_unbounded_wait_for_join() -> None:
    assert not reports('CG-034', 'async def job(db: AsyncSession):\n    async with AsyncSession() as db:\n        task = asyncio.create_task(f(db))\n        await asyncio.wait_for(task, timeout=None)')
    assert reports('CG-034', 'async def job(db: AsyncSession):\n    async with AsyncSession() as db:\n        task = asyncio.create_task(f(db))\n        await asyncio.shield(task)')


def test_discard_after_two_exiting_branches() -> None:
    assert not reports('CG-035', 'async def work(): pass\nasync def job(db: AsyncSession):\n    if flag: return\n    else: raise RuntimeError()\n    work()')


def test_break_in_cleanup_reaches_reraise() -> None:
    assert not reports('CG-033', 'async def job(db: AsyncSession):\n    try: await work()\n    except asyncio.CancelledError as exc:\n        for item in items:\n            if item: break\n        raise')
    assert reports('CG-033', 'async def job(db: AsyncSession):\n    try: await work()\n    except asyncio.CancelledError as exc:\n        for item in items:\n            if item: return\n        raise')


def test_stdlib_exception_alias_is_resolved() -> None:
    assert reports('CG-033', 'from builtins import BaseException as Root\nasync def job(db: AsyncSession):\n    try: await work()\n    except Root:\n        pass')


def test_annotation_preserves_import() -> None:
    assert reports('CG-031', 'asyncio: object\nasync def job(db: AsyncSession):\n    await asyncio.gather(f(db), g(db))')


def test_join_under_try_finally() -> None:
    assert not reports('CG-034', 'async def job(db: AsyncSession):\n    async with AsyncSession() as db:\n        task = asyncio.create_task(f(db))\n        try: await other()\n        finally: await task')


def test_zero_assignment_path_survives_budget() -> None:
    assert reports('CG-031', 'async def job(db: AsyncSession):\n    alias = db\n    if flag0: alias = other0\n    if flag1: alias = other1\n    if flag2: alias = other2\n    if flag3: alias = other3\n    if flag4: alias = other4\n    if flag5: alias = other5\n    if flag6: alias = other6\n    if flag7: alias = other7\n    if flag8: alias = other8\n    if flag9: alias = other9\n    if flag10: alias = other10\n    if flag11: alias = other11\n    if flag12: alias = other12\n    if flag13: alias = other13\n    if flag14: alias = other14\n    if flag15: alias = other15\n    if flag16: alias = other16\n    if flag17: alias = other17\n    if flag18: alias = other18\n    if flag19: alias = other19\n    await asyncio.gather(f(alias),g(db))')


def test_correlated_boolean_branches() -> None:
    assert not reports('CG-031', 'async def job(db: AsyncSession, flag: bool):\n    a = other\n    b = other\n    if flag: a = db\n    if not flag: b = db\n    await asyncio.gather(f(a), g(b))')
