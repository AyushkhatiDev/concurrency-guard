from __future__ import annotations

from pathlib import Path


def test_resolve_time_module_aliases() -> None:
    from concurrency_guard.scanner.ast_rules import scan_source_code

    source = 'import time as t\nasync def f(): t.sleep(1)'
    assert "CG-025" in {item.rule_id for item in scan_source_code(source)}


def test_resolve_renamed_blocking_sleep() -> None:
    from concurrency_guard.scanner.ast_rules import scan_source_code

    source = 'from time import sleep as pause\nasync def f(): pause(1)'
    assert "CG-025" in {item.rule_id for item in scan_source_code(source)}


def test_respect_shadowed_sleep_parameters() -> None:
    from concurrency_guard.scanner.ast_rules import scan_source_code

    source = 'from time import sleep\nasync def f(sleep): await sleep(1)'
    assert "CG-025" not in {item.rule_id for item in scan_source_code(source)}


def test_exception_groups() -> None:
    import sys

    from concurrency_guard.scanner.ast_rules import scan_source_code

    if sys.version_info >= (3, 11):
        source = "async def f():\n    try: await job()\n    except* asyncio.CancelledError: pass"
        assert "CG-033" in {item.rule_id for item in scan_source_code(source)}


def test_track_reassigned_cancellation() -> None:
    from concurrency_guard.scanner.ast_rules import scan_source_code

    source = 'async def f():\n    try: await job()\n    except asyncio.CancelledError as exc:\n        exc = RuntimeError()\n        raise exc'
    assert "CG-033" in {item.rule_id for item in scan_source_code(source)}


def test_exhaustive_match_reraises() -> None:
    import sys

    from concurrency_guard.scanner.ast_rules import scan_source_code

    if sys.version_info >= (3, 10):
        source = ("async def f():\n    try: await job()\n    except asyncio.CancelledError:\n"
                  "        match x:\n            case 1: raise\n            case _: raise")
        assert "CG-033" not in {f.rule_id for f in scan_source_code(source)}


def test_ignore_unreachable_cleanup_returns() -> None:
    from concurrency_guard.scanner.ast_rules import scan_source_code

    source = 'async def f():\n    try: await job()\n    except BaseException:\n        while False: return\n        raise'
    assert "CG-033" not in {item.rule_id for item in scan_source_code(source)}


def test_follow_walrus_session_aliases() -> None:
    from concurrency_guard.scanner.ast_rules import scan_source_code

    source = 'async def job(db: AsyncSession):\n    (s := db)\n    await asyncio.gather(load(s), save(db))'
    assert "CG-031" in {item.rule_id for item in scan_source_code(source)}


def test_propagate_unpacked_session_identity() -> None:
    from concurrency_guard.scanner.ast_rules import scan_source_code

    source = 'async def job(db: AsyncSession):\n    s, x = db, 1\n    await asyncio.gather(load(s), save(db))'
    assert "CG-031" in {item.rule_id for item in scan_source_code(source)}


def test_conditional_task_join() -> None:
    import ast

    from concurrency_guard.async_rules import joined_task_names

    assert joined_task_names(ast.parse("await (task if flag else task)", mode="eval").body, {}) == {"task"}
    assert not joined_task_names(ast.parse("await (task if flag else other)", mode="eval").body, {})


def test_resolve_helper_lock_parameters() -> None:
    from concurrency_guard.scanner.ast_rules import scan_source_code

    source = 'async def helper(mutex):\n    async with mutex: pass\nasync def job(lock):\n    async with lock: await helper(lock)'
    assert "CG-032" in {item.rule_id for item in scan_source_code(source)}


def test_ignored_sleep_is_preserved() -> None:
    from concurrency_guard.patcher.cst_fixer import apply_all_fixes

    source = "import time\nasync def job():\n    time.sleep(1)  # cg:ignore[CG-025]\n    time.sleep(2)\n"
    patched = apply_all_fixes(source)
    assert "time.sleep(1)  # cg:ignore" in patched and "await asyncio.sleep(2)" in patched


def test_shadowed_asyncio_skips_fix() -> None:
    from concurrency_guard.patcher.cst_fixer import apply_all_fixes

    source = "import time\nasync def job(asyncio):\n    time.sleep(1)\n"
    assert apply_all_fixes(source) == source


def test_loop_dispatch_is_manual() -> None:
    from concurrency_guard.patcher.cst_fixer import apply_all_fixes_with_report

    code = ("from django.db import transaction\ndef send(ids):\n    with transaction.atomic():\n"
            "        for key in ids:\n            task.delay(key)\n")
    result = apply_all_fixes_with_report(code)
    assert result.code == code and any(s.rule_id == "CG-022" for s in result.skipped)


def test_deferred_argument_rebinding() -> None:
    from concurrency_guard.patcher.cst_fixer import apply_all_fixes

    code = "def job(key):\n    with transaction.atomic():\n        send.delay(key)\n        key = 0\n"
    assert apply_all_fixes(code) == code


def test_nested_orm_fix_is_manual() -> None:
    from concurrency_guard.patcher.cst_fixer import apply_all_fixes

    code = "def job():\n    def inner(): pass\n    row = User.objects.get(pk=1)\n    row.count += 1\n    row.save()\n"
    assert apply_all_fixes(code) == code


def test_mixed_django_and_local_updates() -> None:
    from concurrency_guard.patcher.cst_fixer import apply_all_fixes

    code = "def job(stats):\n    row = User.objects.get(pk=1)\n    row.count += 1\n    stats.count += 1\n    row.save()\n"
    assert apply_all_fixes(code, rules={"CG-017"}) == code


def test_stale_patch_cannot_overwrite_editor_changes(tmp_path: Path) -> None:
    import pytest

    from concurrency_guard.atomic_io import atomic_write_text

    target = tmp_path / "editor.py"
    target.write_text("new")
    with pytest.raises(OSError, match="Source changed"):
        atomic_write_text(target, "patched", expected="old")
    assert target.read_text() == "new"


def test_invalid_cache_metadata() -> None:
    import pytest

    from concurrency_guard.cache.manager import dict_to_finding

    cases: list[dict[str, object]] = [{"lineno": -1}, {"col_offset": -1}, {"cwe": []}, {"lineno": None}]
    for data in cases:
        with pytest.raises(ValueError):
            dict_to_finding({"rule_id": "CG-025", **data})


def test_removed_import_still_impacts_caller(tmp_path: Path) -> None:
    from concurrency_guard.diff_scope import impacted_python_paths
    from concurrency_guard.project_graph import ProjectSymbolGraph

    caller = tmp_path / "caller.py"
    caller.write_text("import removed")
    removed = {tmp_path / "removed.py"}
    graph = ProjectSymbolGraph.build([caller], roots=[tmp_path], removed_files=removed)
    assert impacted_python_paths(tmp_path, "base", [caller], graph, changed=removed) == {caller}


def test_duplicate_inputs_only_parse_once(tmp_path: Path) -> None:
    from unittest.mock import patch

    from concurrency_guard.engine import ParsedModule, scan_project_parallel

    path = tmp_path / "job.py"
    path.write_text("pass")
    with patch.object(ParsedModule, "from_file", wraps=ParsedModule.from_file) as parse:
        scan_project_parallel([path, path])
    parse.assert_called_once_with(path)


def test_dependency_hash_follows_snapshot(tmp_path: Path) -> None:
    from concurrency_guard.engine import parse_modules_parallel
    from concurrency_guard.project_graph import ProjectSymbolGraph

    paths = [tmp_path / name for name in ("caller.py", "helper.py", "leaf.py")]
    for path, text in zip(paths, ("import helper", "import leaf", "x = 0")):
        path.write_text(text)
    parsed = parse_modules_parallel(paths)
    old = ProjectSymbolGraph.build(paths, parsed_modules=parsed).get_dependency_digest(paths[0])
    paths[-1].write_text("x = 1")
    assert ProjectSymbolGraph.build(paths, parsed_modules=parsed).get_dependency_digest(paths[0]) == old
    assert ProjectSymbolGraph.build(paths).get_dependency_digest(paths[0]) != old


def test_alias_diagnostic_formats(tmp_path: Path) -> None:
    import json

    from typer.testing import CliRunner

    from concurrency_guard.cli import app

    path = tmp_path / "job.py"
    path.write_text("import time as t\nasync def job(): t.sleep(1)")
    for fmt in ("json", "sarif"):
        result = CliRunner().invoke(app, ["scan", str(path), "--no-cache", "--format", fmt])
        assert result.exit_code == 1
        payload = json.loads(result.stdout)
        if fmt == "json":
            assert payload["findings"][0]["rule_id"] == "CG-025"
        else:
            assert payload["runs"][0]["results"][0]["ruleId"] == "CG-025"


def test_malformed_plugin_output(tmp_path: Path) -> None:
    from typer.testing import CliRunner

    from concurrency_guard.cli import app

    (tmp_path / "pyproject.toml").write_text('[tool.cguard]\nplugins = ["plugin.py"]\n')
    plugin = tmp_path / "plugin.py"
    for expression in ("iter([])", "[ASTFinding(self.rule_id, 'test.py', -1, 'f', 'test', 'fix')]"):
        plugin.write_text("from concurrency_guard.scanner.ast_rules import ASTFinding\n"
                          "class Rule:\n    rule_id = 'TEST-1'\n    severity = 'HIGH'\n    cwe = 'CWE-362'\n"
                          f"    def check(self, module): return {expression}\nPLUGIN = Rule()\n")
        result = CliRunner().invoke(app, ["scan", str(tmp_path), "--allow-plugins", "--no-cache"])
        assert result.exit_code == 2 and "TEST-1" in result.output
