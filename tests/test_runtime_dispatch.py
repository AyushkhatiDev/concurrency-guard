"""Resolution and shadowing controls for asyncio entry points."""
import ast
from textwrap import dedent, indent

from concurrency_guard.runtime_keys import MAX_KEY, literal_key
from concurrency_guard.scanner.ast_rules import scan_source_code


def findings(body: str) -> set[str]:
    source = "import asyncio\nasync def work(): pass\nasync def job():\n"
    return {f.rule_id for f in scan_source_code(source + indent(dedent(body), "    "))}


def test_expanded_getattr() -> None:
    assert "CG-037" not in findings("""
        getattr(asyncio, "run", *args)(work())
        """)


def test_empty_sequence() -> None:
    assert "CG-037" not in findings("""
        [asyncio.run(work()) for item in []]
        """)


def test_dead_filter() -> None:
    assert "CG-037" not in findings("""
        [asyncio.run(work()) for item in data if False]
        """)


def test_reassigned_loop() -> None:
    assert "CG-026" not in findings("""
        async def nested(loop):
            loop = owner
            loop.create_task(work())
        """)


def test_saved_key() -> None:
    assert "CG-037" in findings("""
        key = "run"
        getattr(asyncio, key)(work())
        """)


def test_concatenated() -> None:
    assert "CG-026" in findings("""
        prefix = "create_"
        getattr(asyncio, prefix + "task")(work())
        """)


def test_formatted() -> None:
    assert "CG-026" in findings("""
        verb = "create"
        getattr(asyncio, f"{verb}_task")(work())
        """)


def test_conditional_key() -> None:
    assert "CG-037" in findings("""
        key = "run" if debug else "r" + "un"
        getattr(asyncio, key)(work())
        """)


def test_joined() -> None:
    assert "CG-026" in findings("""
        getattr(asyncio, "_".join(("create", "task")))(work())
        """)


def test_lower_key() -> None:
    assert "CG-037" in findings("""
        getattr(asyncio, "RUN".lower())(work())
        """)


def test_strip_key() -> None:
    assert "CG-037" in findings("""
        getattr(asyncio, " run ".strip())(work())
        """)


def test_prefix() -> None:
    assert "CG-037" in findings("""
        getattr(asyncio, "api_run".removeprefix("api_"))(work())
        """)


def test_inline_key() -> None:
    assert "CG-037" in findings("""
        getattr(asyncio, (key := "run"))(work())
        """)


def test_computed_selector() -> None:
    assert "CG-037" in findings("""
        from operator import attrgetter
        attrgetter("r" + "un")(asyncio)(work())
        """)


def test_dotted() -> None:
    assert "CG-026" in findings("""
        from operator import attrgetter
        attrgetter("tasks.create_task")(asyncio)(work())
        """)


def test_tuple_key() -> None:
    assert "CG-037" in findings("""
        mod, key = asyncio, "run"
        getattr(mod, key)(work())
        """)


def test_computed_index() -> None:
    assert "CG-037" in findings("""
        key = "g" + "o"
        {"go": asyncio.run, "stay": other}[key](work())
        """)


def test_computed_label() -> None:
    assert "CG-037" in findings("""
        {"go": other, "g"+"o": asyncio.run}["go"](work())
        """)


def test_negative() -> None:
    assert "CG-037" in findings("""
        (other, asyncio.run)[-1](work())
        """)


def test_uniform() -> None:
    assert "CG-037" in findings("""
        {"a": asyncio.run, "b": getattr(asyncio, "run")}[choice](work())
        """)


def test_sequence_choice() -> None:
    assert "CG-026" in findings("""
        [asyncio.create_task, asyncio.tasks.create_task][choice](work())
        """)


def test_fallback() -> None:
    assert "CG-037" in findings("""
        {"safe": service.run}.get("missing", asyncio.run)(work())
        """)


def test_fake_loop() -> None:
    assert "CG-037" not in findings("""
        asyncio.loop.run_forever()
        """)


def test_absent_number() -> None:
    assert "CG-037" not in findings("""
        {"key": asyncio.run}.get(42)(work())
        """)


def test_expanded_table() -> None:
    assert "CG-037" not in findings("""
        {**asyncio.run, "go": asyncio.run}[choice](work())
        """)


def test_expanded_get() -> None:
    assert "CG-037" not in findings("""
        {**asyncio.run}.get(choice, asyncio.run)(work())
        """)


def test_joined_arms() -> None:
    assert "CG-037" in findings("""
        if flag:
            start = asyncio.run
        else:
            start = getattr(asyncio, "run")
        start(work())
        """)


def test_annotated_join() -> None:
    assert "CG-037" in findings("""
        if flag:
            key: str = "run"
        else:
            key = "r"+"un"
        getattr(asyncio,key)(work())
        """)


def test_walrus_key() -> None:
    assert "CG-037" in findings("""
        (key := "run")
        getattr(asyncio,key)(work())
        """)


def test_local_table() -> None:
    assert "CG-037" in findings("""
        handlers = {"go": asyncio.run, "stay": service.run}
        handlers["go"](work())
        """)


def test_uniform_saved() -> None:
    assert "CG-037" in findings("""
        handlers = {"go": asyncio.run, "also": asyncio.run}
        handlers[key](work())
        """)


def test_chained_table() -> None:
    assert "CG-037" not in findings("""
        handlers = {}
        handlers = alias = {"go": asyncio.run}
        alias["go"] = service.run
        handlers["go"](work())
        """)


def test_string_as_method() -> None:
    assert "CG-037" not in findings("""
        start = "asyncio.run"
        start(work())
        """)


def test_invalid_loop_factory() -> None:
    assert "CG-037" not in findings("""
        asyncio.get_running_loop(42).run_forever()
        """)


def test_sequence_key() -> None:
    assert "CG-037" in findings("""
        getattr(asyncio, ("pause", "run")[-1])(work())
        """)


def test_mapped_key() -> None:
    assert "CG-037" in findings("""
        getattr(asyncio, {"start": "run"}["start"])(work())
        """)


def test_conflicting_branch() -> None:
    assert "CG-037" not in findings("""
        if flag:
            start = asyncio.run
        else:
            start = service.run
        start(work())
        """)


def test_mutated_table() -> None:
    assert "CG-037" not in findings("""
        handlers = {"go": asyncio.run}
        handlers["go"] = service.run
        handlers["go"](work())
        """)


def test_table_escape() -> None:
    assert "CG-037" not in findings("""
        handlers = {"go": asyncio.run}
        configure(handlers)
        handlers["go"](work())
        """)


def test_unknown_fallback() -> None:
    assert "CG-037" not in findings("""
        {"go": asyncio.run}.get(choice, service.run)(work())
        """)


def test_mixed_index() -> None:
    assert "CG-037" not in findings("""
        [asyncio.run, service.run][choice](work())
        """)


def test_format_conversion() -> None:
    assert "CG-037" not in findings("""
        key = "run"
        getattr(asyncio, f"{key!r}")(work())
        """)


def test_interpolated_unknown() -> None:
    assert "CG-026" not in findings("""
        getattr(asyncio, f"{service}_task")(work())
        """)


def test_reassigned_key() -> None:
    assert "CG-037" not in findings("""
        key = "run"
        key = "sleep"
        getattr(asyncio,key)(work())
        """)


def test_absent_branch() -> None:
    assert "CG-026" not in findings("""
        if enabled:
            launch = asyncio.create_task
        launch(work())
        """)


def test_ambiguous_table() -> None:
    assert "CG-037" not in findings("""
        handlers = {"a": asyncio.run, "b": service.run}
        handlers[key](work())
        """)


def test_session_sharing() -> None:
    assert "CG-031" in findings("""
        key = "gath" + "er"
        async with AsyncSession() as db:
            await getattr(asyncio,key)(read(db), write(db))
        """)


def test_reused_coroutine() -> None:
    assert "CG-036" in findings("""
        c = work()
        key = "shi" + "eld"
        await getattr(asyncio, key)(c)
        await c
        """)


def test_cancellation() -> None:
    assert "CG-033" in findings("""
        key = "Cancelled" + "Error"
        try: await work()
        except getattr(asyncio, key): pass
        """)


def test_negative_out_of_range() -> None:
    assert "CG-037" not in findings("""
        getattr(asyncio, ("run",)[-2])(work())
        """)


def test_key_size_limit() -> None:
    assert literal_key(ast.Constant("x" * MAX_KEY), {}) == "x" * MAX_KEY
    assert literal_key(ast.Constant("x" * (MAX_KEY + 1)), {}) is None
    expression = ast.parse('"x" + "y"', mode="eval").body
    assert literal_key(expression, {}) == "xy"


def test_resolution_depth_limit() -> None:
    expression = ast.parse("+".join(['"x"'] * 20), mode="eval").body
    assert literal_key(expression, {}) is None


def test_readme_example() -> None:
    assert "CG-026" in findings("""
        verb = "create"
        launch = getattr(asyncio, f"{verb}_task")
        routes = {"fast": launch, "normal": asyncio.create_task}
        routes[choice](work())
        """)
