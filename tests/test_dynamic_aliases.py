"""Resolution and shadowing controls for asyncio entry points."""
from textwrap import dedent, indent

from concurrency_guard.scanner.ast_rules import scan_source_code


def findings(body: str) -> set[str]:
    source = "import asyncio\nasync def work(): pass\nasync def job():\n"
    return {f.rule_id for f in scan_source_code(source + indent(dedent(body), "    "))}


def test_imported_loop_factory() -> None:
    assert "CG-037" in findings("""
        from asyncio import get_running_loop as current
        saved = current()
        saved.run_forever()
        """)


def test_module_copy() -> None:
    assert "CG-037" in findings("""
        a = asyncio
        a.run(work())
        """)


def test_annotated() -> None:
    assert "CG-026" in findings("""
        launch: object = asyncio.create_task
        launch(work())
        """)


def test_factory_copy() -> None:
    assert "CG-037" in findings("""
        current = asyncio.get_running_loop
        current().run_forever()
        """)


def test_legacy_factory() -> None:
    assert "CG-037" in findings("""
        loop_factory = asyncio.get_event_loop
        loop_factory().run_forever()
        """)


def test_runner_class() -> None:
    assert "CG-037" in findings("""
        Factory = asyncio.Runner
        Factory().run(work())
        """)


def test_runner_method() -> None:
    assert "CG-037" in findings("""
        run = asyncio.Runner().run
        run(work())
        """)


def test_saved_until() -> None:
    assert "CG-037" in findings("""
        start = asyncio.get_running_loop().run_until_complete
        start(work())
        """)


def test_saved_forever() -> None:
    assert "CG-037" in findings("""
        start = asyncio.get_event_loop().run_forever
        start()
        """)


def test_loop_task() -> None:
    assert "CG-026" in findings("""
        launch = asyncio.get_running_loop().create_task
        launch(work())
        """)


def test_cancel_class() -> None:
    assert "CG-033" in findings("""
        Stop = asyncio.CancelledError
        try: await work()
        except Stop: pass
        """)


def test_qualified_cancel_class() -> None:
    assert "CG-033" in findings("""
        Stop = asyncio.exceptions.CancelledError
        try: await work()
        except Stop: pass
        """)


def test_wait_copy() -> None:
    assert "CG-034" not in findings("""
        wait = asyncio.wait
        async with AsyncSession() as db:
            task = asyncio.create_task(use(db))
            await wait([task])
        """)


def test_new_loop() -> None:
    assert "CG-037" in findings("""
        asyncio.new_event_loop().run_until_complete(work())
        """)


def test_tasks_module() -> None:
    assert "CG-026" in findings("""
        asyncio.tasks.create_task(work())
        """)


def test_runners() -> None:
    assert "CG-037" in findings("""
        from asyncio.runners import Runner as R
        R().run(work())
        """)


def test_events() -> None:
    assert "CG-037" in findings("""
        from asyncio.events import get_running_loop as current
        current().run_forever()
        """)


def test_real_taskgroup() -> None:
    assert "CG-036" in findings("""
        from asyncio.taskgroups import TaskGroup
        c = work()
        async with TaskGroup() as tg:
            tg.create_task(c)
            tg.create_task(c)
        """)


def test_literal_getattr() -> None:
    assert "CG-037" in findings("""
        getattr(asyncio, "run")(work())
        """)


def test_walrus() -> None:
    assert "CG-037" in findings("""
        (start := asyncio.run)(work())
        """)


def test_agreement() -> None:
    assert "CG-037" in findings("""
        start = asyncio.run if debug else getattr(asyncio, "run")
        start(work())
        """)


def test_index() -> None:
    assert "CG-037" in findings("""
        (service.run, asyncio.run)[1](work())
        """)


def test_dispatch() -> None:
    assert "CG-037" in findings("""
        {"go": service.run, "go": asyncio.run}["go"](work())
        """)


def test_match_capture() -> None:
    assert "CG-037" not in findings("""
        start = asyncio.run
        match service:
            case start:
                start(work())
        """)


def test_parallel() -> None:
    assert "CG-026" in findings("""
        run, launch = asyncio.run, asyncio.create_task
        launch(work())
        """)


def test_starred_target() -> None:
    assert "CG-037" not in findings("""
        [*start] = [asyncio.run]
        start(work())
        """)


def test_dynamic_gather() -> None:
    assert "CG-031" in findings("""
        join = getattr(asyncio, "gather")
        async with AsyncSession() as db:
            await join(read(db), write(db))
        """)


def test_loop_escape() -> None:
    assert "CG-034" in findings("""
        schedule = asyncio.get_running_loop().create_task
        async with AsyncSession() as db:
            schedule(read(db))
        """)


def test_wait_timeout() -> None:
    assert "CG-034" in findings("""
        wait = asyncio.wait
        async with AsyncSession() as db:
            task = asyncio.create_task(use(db))
            await wait([task], timeout=1)
        """)


def test_dead_launch() -> None:
    assert "CG-026" not in findings("""
        if False: asyncio.create_task(work())
        return
        asyncio.create_task(work())
        """)


def test_keyword_future() -> None:
    assert "CG-026" in findings("""
        asyncio.ensure_future(coro_or_future=work())
        """)


def test_inline_dynamic() -> None:
    assert "CG-037" in findings("""
        getattr(asyncio.get_running_loop(), "run_forever")()
        """)


def test_shadowed_comprehension() -> None:
    assert "CG-037" not in findings("""
        [asyncio.run(work()) for asyncio in services]
        """)


def test_before_rebind() -> None:
    assert "CG-037" in findings("""
        run = asyncio.run
        run(work())
        run = service.run
        """)


def test_scheduler_rebound() -> None:
    assert "CG-026" in findings("""
        spawn = asyncio.create_task
        spawn(work())
        spawn = service.launch
        """)


def test_future_assignment() -> None:
    assert "CG-037" not in findings("""
        if flag: pass
        start(work())
        start = asyncio.run
        """)


def test_saved_walrus() -> None:
    assert "CG-026" in findings("""
        (launch := asyncio.create_task)
        launch(work())
        """)


def test_decorator() -> None:
    assert "CG-037" in findings("""
        @wrap(asyncio.run(work()))
        def nested(): pass
        """)


def test_default() -> None:
    assert "CG-037" in findings("""
        def nested(*, arg=asyncio.run(work())): pass
        """)


def test_bases() -> None:
    assert "CG-037" in findings("""
        class Local(asyncio.run(work())): pass
        """)


def test_earlier_branch() -> None:
    assert "CG-037" not in findings("""
        if flag:
            run(work())
        run = asyncio.run
        """)


def test_unbound_partial() -> None:
    assert "CG-026" in findings("""
        from functools import partial
        launch = partial(asyncio.create_task)
        launch(work())
        """)


def test_inline_attrgetter() -> None:
    assert "CG-037" in findings("""
        from operator import attrgetter
        attrgetter("run")(asyncio)(work())
        """)


def test_saved_attrgetter() -> None:
    assert "CG-026" in findings("""
        from operator import attrgetter
        lookup = attrgetter("create_task")
        lookup(asyncio)(work())
        """)


def test_shadowed_getattr() -> None:
    assert "CG-037" not in findings("""
        getattr = service.lookup
        getattr(asyncio, "run")(work())
        """)


def test_runtime_key() -> None:
    assert "CG-037" not in findings("""
        getattr(asyncio, method)(work())
        """)


def test_opaque_dispatch() -> None:
    assert "CG-037" not in findings("""
        {"go": asyncio.run, **overrides}["go"](work())
        """)


def test_inconsistent_branches() -> None:
    assert "CG-026" not in findings("""
        launch = asyncio.create_task if debug else manager.create_task
        launch(work())
        """)


def test_rebound_scheduler() -> None:
    assert "CG-026" not in findings("""
        launch = asyncio.create_task
        launch = manager.create_task
        launch(work())
        """)


def test_shadowed_comprehension_filter() -> None:
    assert "CG-037" not in findings("""
        {x: 1 for x, asyncio in entries if asyncio.run(work())}
        """)


def test_non_asyncio_owner() -> None:
    assert "CG-026" not in findings("""
        from operator import attrgetter
        attrgetter("create_task")(manager)(work())
        """)


def test_literal_attribute_is_not_path() -> None:
    assert "CG-037" not in findings("""
        getattr(asyncio, "loop.run_forever")()
        """)


def test_rethrow() -> None:
    assert "CG-033" not in findings("""
        Cancel = asyncio.CancelledError
        try: await work()
        except Cancel: raise
        """)


def test_inline_gather() -> None:
    assert "CG-031" in findings("""
        async with AsyncSession() as db:
            await getattr(asyncio, "gather")(read(db), write(db))
        """)
