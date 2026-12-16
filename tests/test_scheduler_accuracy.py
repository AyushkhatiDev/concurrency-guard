"""Paired controls for scheduling and coroutine consumption."""
from textwrap import dedent, indent

from concurrency_guard.scanner.ast_rules import scan_source_code


def reports(rule: str, body: str) -> bool:
    source = "import asyncio\nasync def work(): pass\nasync def job():\n" + indent(dedent(body), "    ")
    return any(f.rule_id == rule for f in scan_source_code(source))


def test_group_retains_task() -> None:
    assert not reports("CG-026", """
        async with asyncio.TaskGroup() as tg:
            tg.create_task(work())
        """)
    assert reports("CG-026", """
        asyncio.create_task(work())
        """)


def test_local_task_import() -> None:
    assert reports("CG-026", """
        from asyncio import create_task as launch
        launch(work())
        """)
    assert not reports("CG-026", """
        from service import create_task
        create_task(work())
        """)


def test_shadowed_module() -> None:
    assert not reports("CG-026", """
        asyncio = service
        asyncio.create_task(work())
        """)


def test_framework_task_owner() -> None:
    assert not reports("CG-026", """
        manager.create_task(work())
        """)


def test_inline_running_loop() -> None:
    assert reports("CG-026", """
        asyncio.get_running_loop().create_task(work())
        """)
    assert not reports("CG-026", """
        service.get_running_loop().create_task(work())
        """)


def test_saved_running_loop() -> None:
    assert reports("CG-026", """
        current = asyncio.get_running_loop()
        current.create_task(work())
        """)
    assert not reports("CG-026", """
        current = asyncio.get_running_loop()
        current = foreign
        current.create_task(work())
        """)


def test_orphan_ensure_future() -> None:
    assert reports("CG-026", """
        asyncio.ensure_future(work())
        """)
    assert not reports("CG-026", """
        asyncio.ensure_future(existing_task)
        """)


def test_future_factory_result_unknown() -> None:
    assert not reports("CG-026", """
        asyncio.ensure_future(get_future())
        """)


def test_saved_ensure_future() -> None:
    assert reports("CG-026", """
        submit = asyncio.ensure_future
        submit(work())
        """)


def test_nested_run() -> None:
    assert reports("CG-037", """
        return asyncio.run(work())
        """)
    assert not reports("CG-037", """
        return await work()
        """)


def test_saved_runner() -> None:
    assert reports("CG-037", """
        start = asyncio.run
        start(work())
        """)
    assert not reports("CG-037", """
        start = asyncio.run
        start = other
        start(work())
        """)


def test_local_run_import() -> None:
    assert reports("CG-037", """
        from asyncio import run as start
        start(work())
        """)
    assert not reports("CG-037", """
        from other import run as start
        start(work())
        """)


def test_deferred_runner() -> None:
    assert not reports("CG-037", """
        await asyncio.to_thread(asyncio.run, work())
        """)
    assert reports("CG-037", """
        await asyncio.to_thread(asyncio.run(work()))
        """)


def test_nested_sync_scope() -> None:
    assert not reports("CG-037", """
        def main():
            asyncio.run(work())
        """)


def test_dead_runner() -> None:
    assert not reports("CG-037", """
        if False: asyncio.run(work())
        return
        asyncio.run(work())
        """)


def test_running_loop_reentry() -> None:
    assert reports("CG-037", """
        asyncio.get_running_loop().run_until_complete(work())
        """)
    assert not reports("CG-037", """
        custom.run_until_complete(work())
        """)


def test_loop_run_forever() -> None:
    assert reports("CG-037", """
        current = asyncio.get_running_loop()
        current.run_forever()
        """)
    assert not reports("CG-037", """
        current = service.get_loop()
        current.run_forever()
        """)


def test_inline_runner() -> None:
    assert reports("CG-037", """
        asyncio.Runner().run(work())
        """)
    assert not reports("CG-037", """
        service.Runner().run(work())
        """)


def test_saved_runner_instance() -> None:
    assert reports("CG-037", """
        runner = asyncio.Runner()
        runner.run(work())
        """)
    assert not reports("CG-037", """
        runner = custom.Runner()
        runner.run(work())
        """)


def test_group_named_loop() -> None:
    assert not reports("CG-026", """
        async with asyncio.TaskGroup() as loop:
            loop.create_task(work())
        """)


def test_shield_consumes_coroutine() -> None:
    assert reports("CG-036", """
        c = work()
        await asyncio.shield(c)
        await c
        """)
    assert not reports("CG-036", """
        t = asyncio.create_task(work())
        await asyncio.shield(t)
        await t
        """)


def test_ensure_future_transfers_ownership() -> None:
    assert reports("CG-036", """
        c = work()
        t = asyncio.ensure_future(c)
        await c
        """)
    assert not reports("CG-036", """
        c = work()
        t = asyncio.ensure_future(c)
        await t
        await t
        """)


def test_wait_for_consumes_when_awaited() -> None:
    assert reports("CG-036", """
        c = work()
        await asyncio.wait_for(c, 3)
        await c
        """)
    assert not reports("CG-036", """
        c = work()
        wrapper = asyncio.wait_for(c, 3)
        await c
        """)


def test_wait_for_keyword_input() -> None:
    assert reports("CG-036", """
        limit = asyncio.wait_for
        c = work()
        await limit(fut=c, timeout=None)
        await c
        """)


def test_shield_alias() -> None:
    assert reports("CG-036", """
        protect = asyncio.shield
        c = work()
        t = protect(c)
        await c
        """)


def test_loop_task_consumes() -> None:
    assert reports("CG-036", """
        current = asyncio.get_running_loop()
        c = work()
        t = current.create_task(c)
        await c
        """)


def test_sync_context_preserves_consumption() -> None:
    assert reports("CG-036", """
        c = work()
        with manager(): await c
        await c
        """)
    assert not reports("CG-036", """
        c = work()
        with manager() as c: await c
        await c
        """)


def test_taskgroup_alias_consumes() -> None:
    assert reports("CG-036", """
        c = work()
        async with asyncio.TaskGroup() as tg:
            launch = tg
            launch.create_task(c)
            tg.create_task(c)
        """)


def test_exception_group_handler_reuse() -> None:
    import sys

    if sys.version_info >= (3, 11):
        assert reports("CG-036", """
            try: await unknown()
            except* ValueError:
                c = work()
                await c
                await c
        """)


def test_unrelated_delete() -> None:
    assert reports("CG-036", """
        c = work()
        await c
        del cache[key]
        await c
        """)
    assert not reports("CG-036", """
        c = work()
        await c
        del c
        await c
        """)


def test_assertion_preserves_prior_await() -> None:
    assert reports("CG-036", """
        c = work()
        await c
        assert ready
        await c
        """)


def test_inline_await_binding() -> None:
    assert reports("CG-036", """
        await (c := work())
        await c
        """)


def test_scheduler_inline_binding() -> None:
    assert reports("CG-036", """
        task = asyncio.create_task(c := work())
        await c
        """)


def test_empty_loop_body() -> None:
    assert not reports("CG-036", """
        for item in []:
            c = work()
            await c
            await c
        """)


def test_short_circuit_runner() -> None:
    assert not reports("CG-037", """
        False and asyncio.run(work())
        True or asyncio.run(work())
        """)
    assert reports("CG-037", """
        True and asyncio.run(work())
        """)


def test_lambda_default_evaluated() -> None:
    assert reports("CG-037", """
        callback = lambda value=asyncio.run(work()): value
        """)
    assert not reports("CG-037", """
        callback = lambda: asyncio.run(work())
        """)


def test_generator_outer_iterable() -> None:
    assert reports("CG-037", """
        items = (x for x in asyncio.run(work()))
        """)
    assert not reports("CG-037", """
        items = (asyncio.run(work()) for x in data)
        """)


def test_runner_context() -> None:
    assert reports("CG-037", """
        with asyncio.Runner() as runner:
            runner.run(work())
        """)
    assert not reports("CG-037", """
        with asyncio.Runner() as runner:
            runner = other
            runner.run(work())
        """)


def test_runner_context_does_not_leak() -> None:
    assert not reports("CG-037", """
        if flag:
            with asyncio.Runner() as r: pass
        else:
            r.run(work())
        """)
