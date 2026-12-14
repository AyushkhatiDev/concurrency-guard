"""Public scanner contracts for coroutine ownership and async scope."""
from textwrap import dedent

from concurrency_guard.scanner.ast_rules import scan_source_code


def reports(rule: str, body: str) -> bool:
    imports = "import asyncio\nfrom sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker\n"
    return any(f.rule_id == rule for f in scan_source_code(imports + dedent(body)))


def test_missing_required_argument() -> None:
    assert not reports("CG-035", """
        async def work(x): pass
        async def job(db: AsyncSession):
            work()
        """)
    assert reports("CG-035", """
        async def work(x): pass
        async def job(db: AsyncSession):
            work(1)
        """)


def test_positional_only_and_extra_keywords() -> None:
    assert not reports("CG-035", """
        async def work(x, /, **kw): pass
        async def job(db: AsyncSession):
            work(x=2)
        """)
    assert reports("CG-035", """
        async def work(x, /, **kw): pass
        async def job(db: AsyncSession):
            work(1, x=2)
        """)


def test_missing_keyword_only_argument() -> None:
    assert not reports("CG-035", """
        async def work(*, x): pass
        async def job(db: AsyncSession):
            work()
        """)
    assert reports("CG-035", """
        async def work(*, x=1): pass
        async def job(db: AsyncSession):
            work()
        """)


def test_duplicate_argument_binding() -> None:
    assert not reports("CG-035", """
        async def work(x): pass
        async def job(db: AsyncSession):
            work(1, x=1)
        """)


def test_extra_positional_argument() -> None:
    assert not reports("CG-035", """
        async def work(): pass
        async def job(db: AsyncSession):
            work(1)
        """)
    assert reports("CG-035", """
        async def work(*items): pass
        async def job(db: AsyncSession):
            work(1)
        """)


def test_discard_via_local_callable_alias() -> None:
    assert reports("CG-035", """
        async def work(): pass
        async def job():
            flush = work
            flush()
        """)
    assert not reports("CG-035", """
        async def work(): pass
        async def job():
            flush = work
            flush = callback
            flush()
        """)


def test_transitive_callable_alias() -> None:
    assert reports("CG-035", """
        async def work(): pass
        async def job():
            flush = work
            finish = flush
            finish()
        """)


def test_use_before_alias_definition() -> None:
    assert not reports("CG-035", """
        async def work(): pass
        async def job():
            flush()
            flush = work
        """)


def test_finally_propagates_active_replacement() -> None:
    assert reports("CG-033", """
        async def job(db: AsyncSession):
            try: await work()
            except asyncio.CancelledError as exc:
                try: raise ValueError()
                finally: raise
        """)
    assert not reports("CG-033", """
        async def job(db: AsyncSession):
            try: await work()
            except asyncio.CancelledError as exc:
                try: raise ValueError()
                finally: raise exc
        """)


def test_finally_return_keeps_original_active() -> None:
    assert not reports("CG-033", """
        async def job(db: AsyncSession):
            try: await work()
            except asyncio.CancelledError as exc:
                try: return
                finally: raise
        """)


def test_mixed_exception_at_finally() -> None:
    assert reports("CG-033", """
        async def job(db: AsyncSession):
            try: await work()
            except asyncio.CancelledError as exc:
                try:
                    if flag: raise exc
                    raise ValueError()
                finally: raise
        """)


def test_factory_transaction_produces_session() -> None:
    assert reports("CG-031", """
        factory = async_sessionmaker(engine)
        async def job(db: AsyncSession):
            async with factory.begin() as client:
                await asyncio.gather(read(client), write(client))
        """)
    assert not reports("CG-031", """
        async def job(db: AsyncSession):
            async with db.begin() as tx:
                await asyncio.gather(read(tx), write(tx))
        """)


def test_factory_transaction_escapes() -> None:
    assert reports("CG-034", """
        factory = async_sessionmaker(engine)
        async def job(db: AsyncSession):
            async with factory.begin() as client:
                asyncio.create_task(read(client))
        """)


def test_scoped_factory_is_shadowed() -> None:
    assert not reports("CG-031", """
        factory = async_sessionmaker(engine)
        async def job(factory):
            async with factory.begin() as client:
                await asyncio.gather(read(client), write(client))
        """)


def test_independent_factory_transactions() -> None:
    assert not reports("CG-031", """
        factory = async_sessionmaker(engine)
        async def job(db: AsyncSession):
            async with factory.begin() as a, factory.begin() as b:
                await asyncio.gather(read(a), write(b))
        """)


def test_gather_alias_at_call_site() -> None:
    assert reports("CG-031", """
        async def job(db: AsyncSession):
            launch = asyncio.gather
            await launch(a(db),b(db))
        """)
    assert not reports("CG-031", """
        async def job(db: AsyncSession):
            launch = asyncio.gather
            launch = other
            await launch(a(db),b(db))
        """)


def test_create_task_alias_at_scope_exit() -> None:
    assert reports("CG-034", """
        async def job(db: AsyncSession):
            launch = asyncio.create_task
            async with AsyncSession() as client:
                launch(read(client))
        """)


def test_repeated_native_await() -> None:
    assert reports("CG-036", """
        async def work(): pass
        async def job():
            pending = work()
            await pending
            await pending
        """)
    assert not reports("CG-036", """
        async def work(): pass
        async def job():
            await work()
            await work()
        """)


def test_aliases_share_consumption() -> None:
    assert reports("CG-036", """
        async def work(): pass
        async def job():
            pending = work()
            saved = pending
            await pending
            await saved
        """)
    assert not reports("CG-036", """
        async def work(): pass
        async def job():
            pending = work()
            saved = work()
            await pending
            await saved
        """)


def test_fresh_allocation_rebind() -> None:
    assert not reports("CG-036", """
        async def work(): pass
        async def job():
            pending = work()
            await pending
            pending = work()
            await pending
        """)


def test_scheduling_consumes_coroutine() -> None:
    assert reports("CG-036", """
        async def work(): pass
        async def job():
            c = work()
            t = asyncio.create_task(c)
            await c
        """)
    assert not reports("CG-036", """
        async def work(): pass
        async def job():
            c = work()
            t = asyncio.create_task(c)
            await t
            await t
        """)


def test_same_coroutine_scheduled_twice() -> None:
    assert reports("CG-036", """
        async def work(): pass
        async def job():
            c = work()
            asyncio.create_task(c)
            asyncio.create_task(coro=c)
        """)


def test_gather_consumes_once_per_invocation() -> None:
    assert reports("CG-036", """
        async def work(): pass
        async def job():
            c = work()
            await asyncio.gather(c,c)
            await c
        """)
    assert not reports("CG-036", """
        async def work(): pass
        async def job():
            c = work()
            await asyncio.gather(c,c)
        """)


def test_starred_literal_gather() -> None:
    assert reports("CG-036", """
        async def work(): pass
        async def job():
            c = work()
            await asyncio.gather(*[c,c])
            await c
        """)


def test_exclusive_consumers() -> None:
    assert not reports("CG-036", """
        async def work(): pass
        async def job():
            c = work()
            if flag: await c
            else: await c
        """)
    assert reports("CG-036", """
        async def work(): pass
        async def job():
            c = work()
            if flag: await c
            else: await c
            await c
        """)


def test_terminated_branch_cannot_consume_later() -> None:
    assert not reports("CG-036", """
        async def work(): pass
        async def job():
            c = work()
            if flag:
                await c
                return
            await c
        """)


def test_taskgroup_duplicate_native_coroutine() -> None:
    assert reports("CG-036", """
        async def work(): pass
        async def job():
            c = work()
            async with asyncio.TaskGroup() as tg:
                tg.create_task(c)
                tg.create_task(c)
        """)
    assert not reports("CG-036", """
        async def work(): pass
        async def job():
            c = work()
            async with manager() as tg:
                tg.create_task(c)
                tg.create_task(c)
        """)


def test_session_reuse_is_not_two_coroutine_allocations() -> None:
    assert not reports("CG-031", """
        async def job(db: AsyncSession):
            c = a(db)
            async with asyncio.TaskGroup() as tg:
                tg.create_task(c)
                tg.create_task(c)
        """)
    assert reports("CG-031", """
        async def job(db: AsyncSession):
            c = a(db)
            d = a(db)
            async with asyncio.TaskGroup() as tg:
                tg.create_task(c)
                tg.create_task(d)
        """)


def test_unknown_awaitable_can_be_reused() -> None:
    assert not reports("CG-036", """
        async def job(future):
            await future
            await future
        """)


def test_async_generator_excluded_from_reuse() -> None:
    assert not reports("CG-036", """
        async def stream(): yield 1
        async def job(db: AsyncSession):
            it = stream()
            await it
            await it
        """)


def test_decorated_factory_has_unknown_return() -> None:
    assert not reports("CG-036", """
        @adapter
        async def work(): pass
        async def job():
            c = work()
            await c
            await c
        """)


def test_nested_scheduler_parameter() -> None:
    assert not reports("CG-036", """
        async def work(): pass
        def outer(asyncio):
            async def job():
                c = work()
                asyncio.create_task(c)
                await c
        """)


def test_walrus_replaces_consumed_object() -> None:
    assert not reports("CG-036", """
        async def work(): pass
        async def job():
            c = work()
            await c
            log(c := work())
            await c
        """)


def test_unpacking_invalidates_old_identity() -> None:
    assert not reports("CG-036", """
        async def work(): pass
        async def job():
            c = work()
            await c
            c, other = values
            await c
        """)


def test_one_report_for_aliased_arguments_in_a_later_gather() -> None:
    code = "async def work(): pass\nasync def job():\n    c = work()\n    await c\n    await asyncio.gather(c, c)"
    assert sum(f.rule_id == "CG-036" for f in scan_source_code(code)) == 1


def test_complex_launch_arguments_require_review() -> None:
    assert not reports("CG-036", """
        async def work(): pass
        async def job():
            a = work()
            b = work()
            await a
            await asyncio.gather(b, (b := work()))
        """)


def test_module_gather_alias() -> None:
    assert reports("CG-031", """
        launch = asyncio.gather
        async def job(db: AsyncSession):
            await launch(read(db), write(db))
        """)


def test_aliased_task_scheduler_reuse() -> None:
    assert reports("CG-036", """
        async def work(): pass
        async def job():
            spawn = asyncio.create_task
            c = work()
            spawn(c)
            await c
        """)


def test_conditional_first_consumption() -> None:
    assert reports("CG-036", """
        async def work(): pass
        async def job():
            c = work()
            if flag: await c
            await c
        """)
    assert not reports("CG-036", """
        async def work(): pass
        async def job():
            c = work()
            if flag: await c
            if not flag: await c
        """)


def test_two_consumers_inside_iteration() -> None:
    assert reports("CG-036", """
        async def work(): pass
        async def job():
            for item in items:
                c = work()
                await c
                await c
        """)
    assert not reports("CG-036", """
        async def work(): pass
        async def job():
            for item in items:
                c = work()
                await c
        """)


def test_handled_replacement_restores_pending_cancellation() -> None:
    assert not reports("CG-033", """
        async def job(db: AsyncSession):
            try: await work()
            except asyncio.CancelledError as exc:
                try: raise ValueError()
                except ValueError: pass
                finally: raise
        """)
    assert reports("CG-033", """
        async def job(db: AsyncSession):
            try: await work()
            except asyncio.CancelledError as exc:
                try: raise ValueError()
                except KeyError: pass
                finally: raise
        """)


def test_finally_propagates_assertion_failure() -> None:
    assert reports("CG-033", """
        async def job(db: AsyncSession):
            try: await work()
            except asyncio.CancelledError as exc:
                try: assert False
                finally: raise
        """)


def test_one_diagnostic_per_reuse_across_branches() -> None:
    code = "async def work(): pass\nasync def f(flag):\n    c = work()\n    if flag: await c\n    else: await c\n    await c"
    findings = [f for f in scan_source_code(code) if f.rule_id == "CG-036"]
    assert len(findings) == 1
    assert findings[0].evidence[-1].line == 6


def test_reuse_inside_try_suite() -> None:
    assert reports("CG-036", """
        async def work(): pass
        async def job():
            try:
                c = work()
                await c
                await c
            except RuntimeError: pass
        """)


def test_literal_positional_unpacking() -> None:
    assert reports("CG-035", """
        async def work(x): pass
        async def job(db: AsyncSession):
            work(*[1])
        """)
    assert not reports("CG-035", """
        async def work(x): pass
        async def job(db: AsyncSession):
            work(*[])
        """)
