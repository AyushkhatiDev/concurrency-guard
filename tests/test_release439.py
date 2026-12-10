import ast

from concurrency_guard.async_rules import handler_reraises


def reraises(body: str) -> bool:
    return handler_reraises(ast.parse(body).body, "exc")


def test_saved_cancellation_identity() -> None:
    assert reraises('saved = exc\nexc = other\nraise saved') is True


def test_annotation_preserves_exception() -> None:
    assert reraises('exc: BaseException\nraise exc') is True


def test_unpacking_overwrites_exception() -> None:
    assert reraises('exc, value = pair\nraise exc') is False


def test_conditional_exception_rebinding() -> None:
    assert reraises('if flag:\n    exc = replacement\nraise exc') is False


def test_conditional_alias_on_continuing_path() -> None:
    assert reraises('if flag:\n    raise\nelse:\n    saved = exc\nraise saved') is True


def test_try_alias_on_fallthrough() -> None:
    assert reraises('try:\n    saved = exc\nexcept LookupError:\n    return\nraise saved') is False


def test_try_rebind_on_fallthrough() -> None:
    assert reraises('try:\n    exc = replacement\nfinally:\n    pass\nraise exc') is False


def test_finally_rebinds_exception() -> None:
    assert reraises('try:\n    pass\nfinally:\n    exc = other\nraise exc') is False


def test_nested_handler_shadow() -> None:
    assert reraises('try:\n    work()\nexcept ValueError as exc:\n    raise exc\nraise') is False


def test_zero_iteration_loop_else() -> None:
    assert reraises('while False:\n    pass\nelse:\n    saved = exc\nraise saved') is True


def test_with_target_shadow() -> None:
    assert reraises('with manager() as exc:\n    pass\nraise exc') is False


def test_match_capture_shadows_exception() -> None:
    if hasattr(ast, "Match"):
        assert not reraises("match value:\n    case exc:\n        raise exc")


def test_aliased_cancellation_exception_module() -> None:
    from concurrency_guard.scanner.ast_rules import scan_source_code

    code = "from asyncio.exceptions import CancelledError as Stop\nasync def job():\n    try: await run()\n    except Stop: pass"
    assert any(f.rule_id == "CG-033" for f in scan_source_code(code))


def test_fully_qualified_cancellation_handler() -> None:
    from concurrency_guard.scanner.ast_rules import scan_source_code

    code = "async def job():\n    try: await run()\n    except asyncio.exceptions.CancelledError: pass"
    assert any(f.rule_id == "CG-033" for f in scan_source_code(code))


def session_rule(body: str, rule: str = "CG-031") -> bool:
    from textwrap import indent

    from concurrency_guard.scanner.ast_rules import scan_source_code

    source = "async def job(db: AsyncSession):\n" + indent(body, "    ")
    return any(f.rule_id == rule for f in scan_source_code(source))


def test_relative_orm_lookalike() -> None:
    from concurrency_guard.scanner.ast_rules import scan_source_code

    code = "from .sqlalchemy import AsyncSession\nasync def job(db: AsyncSession):\n    await asyncio.gather(a(db), b(db))"
    assert not any(f.rule_id == "CG-031" for f in scan_source_code(code))


def test_annotated_module_factory_keeps_binding() -> None:
    from concurrency_guard.scanner.ast_rules import scan_source_code

    code = "factory = async_sessionmaker(engine)\nfactory: object\nasync def job():\n    db = factory()\n    await asyncio.gather(a(db), b(db))"
    assert any(f.rule_id == "CG-031" for f in scan_source_code(code))


def test_unknown_unpack_rebinds_session() -> None:
    assert session_rule('db, other = values\nawait asyncio.gather(a(db), b(db))', 'CG-031') is False


def test_deleted_session_alias() -> None:
    assert session_rule('alias = db\ndel alias\nawait asyncio.gather(a(alias), b(alias))', 'CG-031') is False


def test_inplace_replacement_invalidates_alias() -> None:
    assert session_rule('alias = db\nalias += other\nawait asyncio.gather(a(alias), b(alias))', 'CG-031') is False


def test_literal_starred_gather() -> None:
    assert session_rule('await asyncio.gather(*[a(db), b(db)])', 'CG-031') is True


def test_sync_context_replaces_session() -> None:
    assert session_rule('with resource() as db:\n    await asyncio.gather(a(db), b(db))', 'CG-031') is False


def test_assert_aborts_before_task_join() -> None:
    assert session_rule('async with AsyncSession() as scoped:\n    task = asyncio.create_task(a(scoped))\n    assert False\n    await task', 'CG-034') is True


def test_join_literal_gather() -> None:
    assert session_rule('async with AsyncSession() as scoped:\n    task = asyncio.create_task(a(scoped))\n    await asyncio.gather(*[task])', 'CG-034') is False


def test_wait_keyword_completes_task() -> None:
    assert session_rule('async with AsyncSession() as scoped:\n    task = asyncio.create_task(a(scoped))\n    await asyncio.wait(fs={task})', 'CG-034') is False


def test_join_handles_mixed_gather_arguments() -> None:
    body = "async with AsyncSession() as scoped:\n    task = asyncio.create_task(a(scoped))\n    await asyncio.gather(other, *[task], return_exceptions=True)"
    assert not session_rule(body, "CG-034")


def test_future_cancellation_cannot_mask_asyncio_handler() -> None:
    from concurrency_guard.scanner.ast_rules import scan_source_code

    code = "from concurrent.futures import CancelledError\nasync def job():\n    try: await run()\n    except CancelledError: raise\n    except BaseException: pass"
    assert [f.lineno for f in scan_source_code(code) if f.rule_id == "CG-033"] == [5]


def test_finally_after_early_return() -> None:
    assert reraises('try:\n    exc = other\n    return\nfinally:\n    raise exc') is False


def test_iteration_variable_shadows_session() -> None:
    assert not session_rule("for db in unrelated:\n    await asyncio.gather(a(db), b(db))")
