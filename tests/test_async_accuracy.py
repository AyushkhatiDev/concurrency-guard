"""Behavioral regression cases for async rule precision."""

from textwrap import dedent

from concurrency_guard.scanner.ast_rules import scan_source_code


def reports(rule: str, source: str) -> bool:
    preamble = "import asyncio\nfrom sqlalchemy.ext.asyncio import AsyncSession\n"
    return any(f.rule_id == rule for f in scan_source_code(preamble + dedent(source).lstrip("\n")))


def test_parameter_shadows_asyncio() -> None:
    assert not reports("CG-031", """
        async def job(db: AsyncSession, asyncio):
            await asyncio.gather(f(db), g(db))
        """)
    assert reports("CG-031", """
        async def job(db: AsyncSession):
            await asyncio.gather(f(db), g(db))
        """)


def test_local_rebinding_masks_gather() -> None:
    assert not reports("CG-031", """
        async def job(db: AsyncSession):
            asyncio = backend
            await asyncio.gather(f(db), g(db))
        """)


def test_nested_definition_shadows_import() -> None:
    assert not reports("CG-031", """
        async def job(db: AsyncSession):
            class asyncio: pass
            await asyncio.gather(f(db), g(db))
        """)


def test_handler_name_shadows_module() -> None:
    assert not reports("CG-031", """
        async def job(db: AsyncSession):
            try: await f()
            except Exception as asyncio:
                await asyncio.gather(f(db), g(db))
        """)


def test_function_local_gather_import() -> None:
    assert reports("CG-031", """
        async def job(db: AsyncSession):
            from asyncio import gather as together
            await together(f(db), g(db))
        """)
    assert not reports("CG-031", """
        async def job(db: AsyncSession):
            from foreign import gather as together
            await together(f(db), g(db))
        """)


def test_match_capture_shadows_module() -> None:
    import sys

    if sys.version_info >= (3, 10):
        assert not reports("CG-031", """
            async def job(db: AsyncSession):
                match obj:
                    case asyncio: await asyncio.gather(a(db), b(db))
            """)


def test_module_definition_masks_cancelled_error() -> None:
    assert not reports("CG-033", """
        class CancelledError(Exception): pass
        async def job(db: AsyncSession):
            try: await work()
            except CancelledError:
                pass
        """)


def test_dotted_asyncio_import() -> None:
    assert reports("CG-031", """
        import asyncio.tasks
        async def job(db: AsyncSession):
            await asyncio.gather(f(db), g(db))
        """)
    assert not reports("CG-031", """
        import foreign as asyncio
        async def job(db: AsyncSession):
            await asyncio.gather(f(db), g(db))
        """)


def test_local_import_restores_module() -> None:
    assert reports("CG-031", """
        asyncio = foreign
        async def job(db: AsyncSession):
            import asyncio
            await asyncio.gather(f(db), g(db))
        """)


def test_comprehension_does_not_leak() -> None:
    assert reports("CG-031", """
        values = [asyncio for asyncio in providers]
        async def job(db: AsyncSession):
            await asyncio.gather(f(db), g(db))
        """)


def test_conditional_import_is_ambiguous() -> None:
    assert not reports("CG-031", """
        async def job(db: AsyncSession):
            if flag:
                from alternate import gather as launch
            else:
                from asyncio import gather as launch
            await launch(a(db), b(db))
        """)


def test_nested_import_is_isolated() -> None:
    assert reports("CG-031", """
        async def job(db: AsyncSession):
            def helper():
                import other as asyncio
            await asyncio.gather(f(db), g(db))
        """)


def test_keyword_only_exception_class() -> None:
    assert not reports("CG-033", """
        async def job(*, CancelledError):
            try: await work()
            except CancelledError:
                pass
        """)


def test_function_local_exception_import() -> None:
    assert reports("CG-033", """
        async def job(db: AsyncSession):
            from asyncio.exceptions import CancelledError as Stop
            try: await work()
            except Stop: pass
        """)


def test_stored_coroutines_share_session() -> None:
    assert reports("CG-031", """
        async def job(db: AsyncSession):
            a = f(db)
            b = g(db)
            await asyncio.gather(a,b)
        """)
    assert not reports("CG-031", """
        async def job(db: AsyncSession):
            a = f(db)
            b = g(AsyncSession())
            await asyncio.gather(a,b)
        """)


def test_stored_call_snapshots_arguments() -> None:
    assert reports("CG-031", """
        async def job(db: AsyncSession):
            a = f(db)
            old = db
            db = AsyncSession()
            await asyncio.gather(a, g(old))
        """)
    assert not reports("CG-031", """
        async def job(db: AsyncSession):
            a = f(db)
            db = AsyncSession()
            await asyncio.gather(a, g(db))
        """)


def test_gather_deduplicates_coroutine() -> None:
    assert not reports("CG-031", """
        async def job(db: AsyncSession):
            a = f(db)
            b = a
            await asyncio.gather(a, b)
        """)


def test_detached_stored_coroutine() -> None:
    assert reports("CG-034", """
        async def job(db: AsyncSession):
            async with AsyncSession() as db:
                work = f(db)
                asyncio.create_task(work)
        """)


def test_task_join_via_alias() -> None:
    assert not reports("CG-034", """
        async def job(db: AsyncSession):
            async with AsyncSession() as db:
                task = asyncio.create_task(f(db))
                alias = task
                await alias
        """)
    assert reports("CG-034", """
        async def job(db: AsyncSession):
            async with AsyncSession() as db:
                task = asyncio.create_task(f(db))
                alias = task
                alias = other
                await alias
        """)


def test_task_alias_survives_original_overwrite() -> None:
    assert not reports("CG-034", """
        async def job(db: AsyncSession):
            async with AsyncSession() as db:
                task = asyncio.create_task(f(db))
                alias = task
                task = other
                await alias
        """)


def test_branch_local_task_alias() -> None:
    assert reports("CG-034", """
        async def job(db: AsyncSession):
            async with AsyncSession() as db:
                task = asyncio.create_task(f(db))
                if flag:
                    alias = task
                else:
                    alias = other
                await alias
        """)
    assert not reports("CG-034", """
        async def job(db: AsyncSession):
            async with AsyncSession() as db:
                task = asyncio.create_task(f(db))
                if flag:
                    alias = task
                else:
                    alias = task
                await alias
        """)


def test_chained_task_launch_assignment() -> None:
    assert not reports("CG-034", """
        async def job(db: AsyncSession):
            async with AsyncSession() as db:
                first = task = asyncio.create_task(f(db))
                await first
        """)


def test_task_annotation_preserves_join() -> None:
    assert not reports("CG-034", """
        async def job(db: AsyncSession):
            async with AsyncSession() as db:
                task = asyncio.create_task(f(db))
                task: object
                await task
        """)


def test_inline_gather_waits_for_all_results() -> None:
    assert not reports("CG-034", """
        async def job(db: AsyncSession):
            async with AsyncSession() as db:
                await asyncio.gather(asyncio.create_task(f(db)), other(), return_exceptions=True)
        """)
    assert reports("CG-034", """
        async def job(db: AsyncSession):
            async with AsyncSession() as db:
                await asyncio.gather(asyncio.create_task(f(db)), other())
        """)


def test_zero_trip_loop_retains_session() -> None:
    assert reports("CG-031", """
        async def job(db: AsyncSession):
            for db in rows: pass
            await asyncio.gather(f(db), g(db))
        """)


def test_exclusive_session_aliases() -> None:
    assert not reports("CG-031", """
        async def job(db: AsyncSession):
            other = AsyncSession()
            if flag:
                a, b = db, other
            else:
                a, b = other, db
            await asyncio.gather(f(a),g(b))
        """)


def test_branch_dependent_session_alias() -> None:
    assert reports("CG-031", """
        async def job(db: AsyncSession):
            if flag: alias = db
            else: alias = AsyncSession()
            await asyncio.gather(f(alias),g(db))
        """)


def test_zero_trip_async_iteration() -> None:
    assert reports("CG-031", """
        async def job(db: AsyncSession):
            async for db in stream: pass
            await asyncio.gather(f(db), g(db))
        """)


def test_stored_coroutine_in_taskgroup() -> None:
    assert reports("CG-031", """
        async def job(db: AsyncSession):
            a = f(db)
            b = g(db)
            async with asyncio.TaskGroup() as group:
                group.create_task(a)
                group.create_task(b)
        """)


def test_wait_timeout_alias() -> None:
    assert reports("CG-034", """
        async def job(db: AsyncSession):
            async with AsyncSession() as db:
                task = asyncio.create_task(f(db))
                alias = task
                await asyncio.wait({alias}, timeout=1)
        """)
    assert not reports("CG-034", """
        async def job(db: AsyncSession):
            async with AsyncSession() as db:
                task = asyncio.create_task(f(db))
                alias = task
                await asyncio.wait({alias}, timeout=None)
        """)


def test_partial_wait_alias() -> None:
    assert reports("CG-034", """
        async def job(db: AsyncSession):
            async with AsyncSession() as db:
                task = asyncio.create_task(f(db))
                alias = task
                await asyncio.wait({alias, other}, return_when=asyncio.FIRST_COMPLETED)
        """)


def test_stored_bound_session_method() -> None:
    assert reports("CG-031", """
        async def job(db: AsyncSession):
            a = db.execute(stmt)
            b = db.flush()
            await asyncio.gather(a,b)
        """)


def test_stored_keyword_session() -> None:
    assert reports("CG-031", """
        async def job(db: AsyncSession):
            a = f(client=db)
            b = g(client=db)
            await asyncio.gather(a,b)
        """)


def test_handler_walrus_replaces_exception() -> None:
    assert reports("CG-033", """
        async def job(db: AsyncSession):
            try: await work()
            except asyncio.CancelledError as exc:
                if (exc := ValueError()): pass
                raise exc
        """)
    assert not reports("CG-033", """
        async def job(db: AsyncSession):
            try: await work()
            except asyncio.CancelledError as exc:
                if (saved := exc): pass
                raise saved
        """)


def test_handler_assignment_expression_as_value() -> None:
    assert not reports("CG-033", """
        async def job(db: AsyncSession):
            try: await work()
            except asyncio.CancelledError as exc:
                saved = (alias := exc)
                raise alias
        """)


def test_handler_raises_assignment_value() -> None:
    assert not reports("CG-033", """
        async def job(db: AsyncSession):
            try: await work()
            except asyncio.CancelledError as exc:
                raise (saved := exc)
        """)
    assert reports("CG-033", """
        async def job(db: AsyncSession):
            try: await work()
            except asyncio.CancelledError as exc:
                raise (exc := replacement)
        """)


def test_handler_conditional_raise_value() -> None:
    assert not reports("CG-033", """
        async def job(db: AsyncSession):
            try: await work()
            except asyncio.CancelledError as exc:
                saved = exc
                raise (exc if flag else saved)
        """)
    assert reports("CG-033", """
        async def job(db: AsyncSession):
            try: await work()
            except asyncio.CancelledError as exc:
                raise (exc if flag else ValueError())
        """)


def test_short_circuit_assignment_is_optional() -> None:
    assert reports("CG-033", """
        async def job(db: AsyncSession):
            try: await work()
            except asyncio.CancelledError as exc:
                if flag and (saved := exc): pass
                raise saved
        """)


def test_handler_call_argument_rebinding() -> None:
    assert reports("CG-033", """
        async def job(db: AsyncSession):
            try: await work()
            except asyncio.CancelledError as exc:
                log(value=(exc := other))
                raise exc
        """)
    assert not reports("CG-033", """
        async def job(db: AsyncSession):
            try: await work()
            except asyncio.CancelledError as exc:
                log(value=(alias := exc))
                raise alias
        """)


def test_lambda_defaults_execute_in_handler() -> None:
    assert reports("CG-033", """
        async def job(db: AsyncSession):
            try: await work()
            except asyncio.CancelledError as exc:
                callback = lambda x=(exc := other): x
                raise exc
        """)
    assert not reports("CG-033", """
        async def job(db: AsyncSession):
            try: await work()
            except asyncio.CancelledError as exc:
                callback = lambda: (exc := other)
                raise exc
        """)


def test_comprehension_conditional_exception_write() -> None:
    assert reports("CG-033", """
        async def job(db: AsyncSession):
            try: await work()
            except asyncio.CancelledError as exc:
                values = [(exc := other) for item in items]
                raise exc
        """)
    assert not reports("CG-033", """
        async def job(db: AsyncSession):
            try: await work()
            except asyncio.CancelledError as exc:
                values = ((exc := other) for item in items)
                raise exc
        """)


def test_handler_import_replaces_exception() -> None:
    assert reports("CG-033", """
        async def job(db: AsyncSession):
            try: await work()
            except asyncio.CancelledError as exc:
                import logging as exc
                raise exc
        """)


def test_local_definition_replaces_exception() -> None:
    assert reports("CG-033", """
        async def job(db: AsyncSession):
            try: await work()
            except asyncio.CancelledError as exc:
                class exc(Exception): pass
                raise exc
        """)


def test_context_expression_rebinds_exception() -> None:
    assert reports("CG-033", """
        async def job(db: AsyncSession):
            try: await work()
            except asyncio.CancelledError as exc:
                with cleanup(exc := other): pass
                raise exc
        """)


def test_assertion_interrupts_cancellation() -> None:
    assert reports("CG-033", """
        async def job(db: AsyncSession):
            try: await work()
            except asyncio.CancelledError as exc:
                assert False
                raise
        """)
    assert not reports("CG-033", """
        async def job(db: AsyncSession):
            try: await work()
            except asyncio.CancelledError as exc:
                assert True
                raise
        """)


def test_loop_target_overwrites_exception() -> None:
    assert reports("CG-033", """
        async def job(db: AsyncSession):
            try: await work()
            except asyncio.CancelledError as exc:
                for exc in errors: pass
                raise exc
        """)
    assert not reports("CG-033", """
        async def job(db: AsyncSession):
            try: await work()
            except asyncio.CancelledError as exc:
                for item in errors: pass
                raise exc
        """)


def test_match_subject_rebinds_exception() -> None:
    import sys

    if sys.version_info >= (3, 10):
        assert reports("CG-033", """
            async def f():
                try: await work()
                except asyncio.CancelledError as exc:
                    match (exc := other):
                        case _: raise exc
            """)


def test_bare_raise_survives_alias_overwrite() -> None:
    assert not reports("CG-033", """
        async def job(db: AsyncSession):
            try: await work()
            except asyncio.CancelledError as exc:
                exc = replacement
                raise
        """)


def test_exception_chaining_does_not_propagate_original() -> None:
    assert reports("CG-033", """
        async def job(db: AsyncSession):
            try: await work()
            except asyncio.CancelledError as exc:
                raise ValueError() from exc
        """)
    assert not reports("CG-033", """
        async def job(db: AsyncSession):
            try: await work()
            except asyncio.CancelledError as exc:
                raise exc from None
        """)


def test_discarded_local_coroutine() -> None:
    assert reports("CG-035", """
        async def work(): pass
        async def job(db: AsyncSession):
            work()
        """)
    assert not reports("CG-035", """
        async def work(): pass
        async def job(db: AsyncSession):
            await work()
        """)


def test_async_generator_is_not_coroutine() -> None:
    assert not reports("CG-035", """
        async def work(): yield 1
        async def job(db: AsyncSession):
            work()
        """)
    assert reports("CG-035", """
        async def work():
            def child(): yield 1
        async def job(db: AsyncSession):
            work()
        """)


def test_comprehension_walrus_masks_coroutine() -> None:
    assert not reports("CG-035", """
        async def work(): pass
        async def job(db: AsyncSession):
            items = [(work := fn) for fn in items]
            work()
        """)


def test_global_coroutine_can_be_replaced() -> None:
    assert not reports("CG-035", """
        async def work(): pass
        def install():
            global work
            work = callback
        async def job(db: AsyncSession):
            work()
        """)


def test_method_resolves_module_coroutine() -> None:
    assert reports("CG-035", """
        async def work(): pass
        class Handler:
            async def run(self): work()
        """)
    assert not reports("CG-035", """
        class Handler:
            async def work(self): pass
            async def run(self): self.work()
        """)


def test_dynamic_decorator_replaces_coroutine() -> None:
    assert not reports("CG-035", """
        @wrap
        async def work(): pass
        async def job(db: AsyncSession):
            work()
        """)


def test_wildcard_import_can_replace_coroutine() -> None:
    assert not reports("CG-035", """
        async def work(): pass
        from adapter import *
        async def job(db: AsyncSession):
            work()
        """)


def test_discarded_evidence_points_to_definition_and_call() -> None:
    source = "async def cleanup(): pass\nasync def job():\n    cleanup()"
    finding, = [f for f in scan_source_code(source, filename="job.py") if f.rule_id == "CG-035"]
    assert [(s.file, s.line, s.column) for s in finding.evidence] == [("job.py", 1, 0), ("job.py", 3, 4)]


def test_discarded_rule_guidance() -> None:
    from concurrency_guard.explain import explain_rule

    text = explain_rule("CG-035")
    assert all(term in text for term in ("CWE-252", "await flush()", "Autofix: manual"))


def test_returning_coroutine_transfers_ownership() -> None:
    assert not reports("CG-035", """
        async def work(): pass
        async def job(db: AsyncSession):
            return work()
        """)


def test_scheduler_consumes_coroutine() -> None:
    assert not reports("CG-035", """
        async def work(): pass
        async def job(db: AsyncSession):
            asyncio.create_task(work())
        """)


def test_yielding_coroutine_transfers_ownership() -> None:
    assert not reports("CG-035", """
        async def work(): pass
        async def job(db: AsyncSession):
            yield work()
        """)


def test_module_call_after_definition() -> None:
    assert reports('CG-035', 'async def work(): pass\nwork()')
    assert not reports('CG-035', 'work()\nasync def work(): pass\n')


def test_nested_coroutine_shadows_outer_sync() -> None:
    assert reports("CG-035", """
        def work(): pass
        async def job(db: AsyncSession):
            async def work(): pass
            work()
        """)
    assert not reports("CG-035", """
        async def work(): pass
        async def job(db: AsyncSession):
            def work(): pass
            work()
        """)


def test_explicit_call_consumption() -> None:
    assert not reports("CG-035", """
        async def work(): pass
        async def job(db: AsyncSession):
            coro = work()
            coro.close()
        """)


def test_unreachable_discard_after_return() -> None:
    assert not reports("CG-035", """
        async def work(): pass
        async def job(db: AsyncSession):
            return
            work()
        """)


def test_nested_worker_inherits_scheduler_alias() -> None:
    assert reports("CG-031", """
        def outer():
            from asyncio import gather as pair
            async def job(db: AsyncSession):
                await pair(f(db),g(db))
        """)
    assert not reports("CG-031", """
        def outer(asyncio):
            async def job(db: AsyncSession):
                await asyncio.gather(f(db),g(db))
        """)


def test_literal_loop_trip_count() -> None:
    assert not reports("CG-031", """
        async def job(db: AsyncSession):
            for db in [other]: pass
            await asyncio.gather(f(db), g(db))
        """)
    assert reports("CG-031", """
        async def job(db: AsyncSession):
            for db in []: pass
            await asyncio.gather(f(db), g(db))
        """)


def test_unrelated_branches_do_not_exhaust_session_budget() -> None:
    assert reports("CG-031", """
        async def job(db: AsyncSession):
            if flag0: noise0 = 1
            if flag1: noise1 = 1
            if flag2: noise2 = 1
            if flag3: noise3 = 1
            if flag4: noise4 = 1
            if flag5: noise5 = 1
            if flag6: noise6 = 1
            if flag7: noise7 = 1
            if risky: source = db
            else: source = other
            a = source
            await asyncio.gather(f(a),g(db))
        """)


def test_session_instance_is_not_a_constructor() -> None:
    assert not reports("CG-031", """
        async def job(db: AsyncSession):
            value = db()
            await asyncio.gather(f(value),g(value))
        """)


def test_keyword_taskgroup_coroutines() -> None:
    assert reports("CG-031", """
        async def job(db: AsyncSession):
            async with asyncio.TaskGroup() as tg:
                tg.create_task(coro=f(db))
                tg.create_task(coro=g(db))
        """)


def test_keyword_detached_coroutine() -> None:
    assert reports("CG-034", """
        async def job(db: AsyncSession):
            async with AsyncSession() as client:
                asyncio.create_task(coro=f(client))
        """)


def test_unbounded_wait_for_join() -> None:
    assert not reports("CG-034", """
        async def job(db: AsyncSession):
            async with AsyncSession() as db:
                task = asyncio.create_task(f(db))
                await asyncio.wait_for(task, timeout=None)
        """)
    assert reports("CG-034", """
        async def job(db: AsyncSession):
            async with AsyncSession() as db:
                task = asyncio.create_task(f(db))
                await asyncio.shield(task)
        """)


def test_discard_after_two_exiting_branches() -> None:
    assert not reports("CG-035", """
        async def work(): pass
        async def job(db: AsyncSession):
            if flag: return
            else: raise RuntimeError()
            work()
        """)


def test_break_in_cleanup_reaches_reraise() -> None:
    assert not reports("CG-033", """
        async def job(db: AsyncSession):
            try: await work()
            except asyncio.CancelledError as exc:
                for item in items:
                    if item: break
                raise
        """)
    assert reports("CG-033", """
        async def job(db: AsyncSession):
            try: await work()
            except asyncio.CancelledError as exc:
                for item in items:
                    if item: return
                raise
        """)


def test_stdlib_exception_alias_is_resolved() -> None:
    assert reports("CG-033", """
        from builtins import BaseException as Root
        async def job(db: AsyncSession):
            try: await work()
            except Root:
                pass
        """)


def test_annotation_preserves_import() -> None:
    assert reports("CG-031", """
        asyncio: object
        async def job(db: AsyncSession):
            await asyncio.gather(f(db), g(db))
        """)


def test_join_under_try_finally() -> None:
    assert not reports("CG-034", """
        async def job(db: AsyncSession):
            async with AsyncSession() as db:
                task = asyncio.create_task(f(db))
                try: await other()
                finally: await task
        """)


def test_zero_assignment_path_survives_budget() -> None:
    assert reports("CG-031", """
        async def job(db: AsyncSession):
            alias = db
            if flag0: alias = other0
            if flag1: alias = other1
            if flag2: alias = other2
            if flag3: alias = other3
            if flag4: alias = other4
            if flag5: alias = other5
            if flag6: alias = other6
            if flag7: alias = other7
            if flag8: alias = other8
            if flag9: alias = other9
            if flag10: alias = other10
            if flag11: alias = other11
            if flag12: alias = other12
            if flag13: alias = other13
            if flag14: alias = other14
            if flag15: alias = other15
            if flag16: alias = other16
            if flag17: alias = other17
            if flag18: alias = other18
            if flag19: alias = other19
            await asyncio.gather(f(alias),g(db))
        """)


def test_correlated_boolean_branches() -> None:
    assert not reports("CG-031", """
        async def job(db: AsyncSession, flag: bool):
            a = other
            b = other
            if flag: a = db
            if not flag: b = db
            await asyncio.gather(f(a), g(b))
        """)
