from __future__ import annotations

import ast
import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from concurrency_guard.cli import app
from concurrency_guard.patcher.cst_fixer import apply_all_fixes, apply_all_fixes_with_report
from concurrency_guard.scanner.ast_rules import scan_source_code


def rules(source: str) -> list[str]:
    return [f.rule_id for f in scan_source_code(source)]


def test_aliased_asyncio_is_not_an_unqualified_binding() -> None:
    source = "import asyncio as aio\nimport time\nasync def f(): time.sleep(1)\n"
    patched = apply_all_fixes(source)
    assert "import asyncio\n" in patched
    assert "await asyncio.sleep(1)" in patched


@pytest.mark.parametrize("header", ['"module docs"\n', '"module docs"\nfrom __future__ import annotations\n'])
def test_preserve_docstring_when_adding_import(header: str) -> None:
    source = header + "import time\nasync def f(): time.sleep(1)\n"
    patched = apply_all_fixes(source)
    assert ast.get_docstring(ast.parse(patched)) == "module docs"
    assert "await asyncio.sleep(1)" in patched
    compile(patched, "fixture.py", "exec")


def wallet(update: str, tail: str = "") -> str:
    return f"def debit():\n    row = Wallet.objects.get(pk=1)\n    {update}\n    row.save()\n{tail}"


@pytest.mark.parametrize("rhs", ["other.balance + fee", "price * quantity", "row.tax + fee"])
def test_independent_field_calculations(rhs: str) -> None:
    assert "CG-017" not in rules(wallet(f"row.balance = {rhs}"))
    assert "CG-017" in rules(wallet("row.balance = fee + row.balance"))


@pytest.mark.parametrize("operator", ["-", "+", "*"])
@pytest.mark.parametrize("rhs", ["fee + tax", "fee if enabled else tax", "fee or tax"])
def test_augmented_assignment_groups_rhs(operator: str, rhs: str) -> None:
    patched = apply_all_fixes(wallet(f"row.balance {operator}= {rhs}"), rules={"CG-017"})
    assert f'F("balance") {operator} ({rhs})' in patched
    assert apply_all_fixes(patched, rules={"CG-017"}) == patched


@pytest.mark.parametrize("extra", ["stats.n = stats.n + 1", "stats.n += 1"])
def test_do_not_rewrite_unrelated_fields(extra: str) -> None:
    code = wallet("row.balance -= amount", f"    {extra}\n")
    assert apply_all_fixes(code, rules={"CG-017"}) == code


def test_model_dependent_operand_is_manual() -> None:
    code = wallet("row.balance -= row.fee")
    assert apply_all_fixes(code, rules={"CG-017"}) == code


@pytest.mark.parametrize("tail", ["row.save()", "return row.balance", "emit(row)", "return row"])
def test_persistent_f_expression_requires_manual_review(tail: str) -> None:
    source = wallet("row.balance += amount", f"    {tail}\n")
    result = apply_all_fixes_with_report(source, rules={"CG-017"})
    assert result.code == source and result.skipped


@pytest.mark.parametrize("binding", ["from unrelated import F", "F = callback", "from unknown import *"])
def test_django_binding_conflicts(binding: str) -> None:
    source = binding + "\n" + wallet("row.balance -= 1")
    assert apply_all_fixes(source, rules={"CG-017"}) == source


def test_asyncio_from_import_conflict() -> None:
    source = "from other import asyncio\nimport time\nasync def f(): time.sleep(1)\n"
    assert apply_all_fixes(source) == source


def test_cancellation_fix_reuses_asyncio_import() -> None:
    source = "import asyncio\nasync def f():\n    try: await job()\n    except BaseException: pass\n"
    result = apply_all_fixes_with_report(source)
    assert "except asyncio.CancelledError:" in result.code
    assert result.unified_diff.count("@@ -") == 1
    assert "+import" not in result.unified_diff
    assert apply_all_fixes(result.code) == result.code


@pytest.mark.parametrize("call", [
    "requests.utils.get_encoding_from_headers(headers)", "requests.Request()", "requests.getter()",
    "subprocess.run_async()", "urllib.request.urlopen_mock()", "requests.Session()",
])
def test_exact_blocking_api_names(call: str) -> None:
    assert "CG-025" not in rules(f"async def f(): {call}")


@pytest.mark.parametrize("call", ["requests.Session().get(url)", "subprocess.getoutput(cmd)",
                                  "urllib.request.urlretrieve(url)"])
def test_synchronous_io_calls(call: str) -> None:
    assert "CG-025" in rules(f"async def f(): {call}")


@pytest.mark.parametrize(("binding", "call"), [
    ("import requests as http", "http.post(url)"),
    ("from subprocess import check_output as read", "read(cmd)"),
    ("from urllib import request as net", "net.urlopen(url)"),
    ("import urllib.request as net", "net.urlopen(url)"),
])
def test_blocking_api_aliases(binding: str, call: str) -> None:
    for code in [f"{binding}\nasync def f(): {call}", f"async def f():\n    {binding}\n    {call}"]:
        assert "CG-025" in rules(code)


@pytest.mark.parametrize("source", [
    "import time\nasync def f():\n    time = client\n    time.sleep(1)",
    "import time\nasync def f():\n    import asyncio as time\n    await time.sleep(1)",
    "import time\nasync def f():\n    from custom import time\n    time.sleep(1)",
    "time = clock\nasync def f(): time.sleep(1)",
    "async def f(requests): requests.get(url)",
    "from time import sleep\nasync def f():\n    def sleep(n): pass\n    sleep(1)",
])
def test_shadowed_io_names(source: str) -> None:
    assert "CG-025" not in rules(source)
    assert apply_all_fixes(source) == source


def test_patch_report_attributes_only_the_verified_rewrite() -> None:
    result = apply_all_fixes_with_report(wallet("row.balance -= 1"))
    assert result.applied == (("CG-017", "debit"),)
    assert any(skip.rule_id == "CG-016" for skip in result.skipped)


def test_json_reports_partial_success_and_skips(tmp_path: Path) -> None:
    target = tmp_path / "mixed.py"
    source = wallet("row.balance -= 1") + """
async def f():
    try: await work()
    except BaseException: pass
    try: await work()
    except BaseException: cleanup()
"""
    target.write_text(source)
    result = CliRunner().invoke(app, ["fix", str(target), "--dry-run", "--format", "json"])
    assert result.exit_code == 0
    report = json.loads(result.stdout)["files"][0]
    assert report["fixed_rules"] == ["CG-017", "CG-033"]
    assert {s["rule_id"] for s in report["skipped"]} == {"CG-016", "CG-033"}
    assert target.read_text() == source


@pytest.mark.parametrize("setting", ['ignore = ["CG-025"]', 'select = ["CG-033"]',
                                     '[per_file_ignores]\n"job.py" = ["CG-025"]'])
def test_write_respects_config(tmp_path: Path, setting: str) -> None:
    config = tmp_path / ".cguard.toml"
    config.write_text(setting + "\n")
    path = tmp_path / "job.py"
    source = "import time\nasync def job(): time.sleep(1)\n"
    path.write_text(source)
    result = CliRunner().invoke(app, ["fix", str(path), "--write", "--config", str(config)])
    assert result.exit_code == 0
    assert path.read_text() == source


def test_invalid_encoding_is_visible_in_fix_json(tmp_path: Path) -> None:
    path = tmp_path / "job.py"
    path.write_bytes(b"# coding: invalid-codec\n")
    result = CliRunner().invoke(app, ["fix", str(path), "--write", "--format", "json"])
    assert result.exit_code == 1
    report = json.loads(result.stdout)
    assert report["preflight_failed"] and not report["files"][0]["is_valid"]
    assert path.read_bytes() == b"# coding: invalid-codec\n"


def test_only_lock_the_reported_fetch() -> None:
    code = """def update():
    with transaction.atomic():
        other = Other.objects.get(pk=1)
        row = Wallet.objects.get(pk=Other.objects.get(pk=2).id)
        row.count += 1
        row.save()
"""
    fixed = apply_all_fixes(code, rules={"CG-016"})
    assert fixed.count("select_for_update") == 1
    assert "Wallet.objects.select_for_update().get(pk=Other.objects.get(pk=2).id)" in fixed


def test_database_increment_does_not_protect_balance_check() -> None:
    source = wallet("if row.balance < amount: return\n    row.balance -= amount")
    patched = apply_all_fixes(source)
    assert 'F("balance") - amount' in patched
    assert "CG-016" in rules(patched)
    assert "CG-017" not in rules(patched)
    assert "CG-016" not in rules(patched.replace("row.balance < amount", "row.active"))


@pytest.mark.parametrize(("binding", "call"), [
    ("import time as clock", "clock.sleep"), ("from time import sleep as pause", "pause"),
    ("from time import sleep", "sleep"),
])
def test_fix_resolved_sleep_imports(binding: str, call: str) -> None:
    code = f"{binding}\nasync def job():\n    {call}(0.1)  # yield\n"
    patched = apply_all_fixes(code)
    assert "await asyncio.sleep(0.1)  # yield" in patched
    assert apply_all_fixes(patched) == patched


@pytest.mark.parametrize("args", ["", "1, 2", "-1", "delay=1", "*delays"])
def test_invalid_or_ambiguous_sleep_calls_are_manual(args: str) -> None:
    source = f"import time\nasync def job(): time.sleep({args})\n"
    assert apply_all_fixes(source) == source


def test_unterminated_source_diff_has_separate_lines() -> None:
    from concurrency_guard.patcher.diff_utils import generate_unified_diff

    diff = generate_unified_diff("old", "new")
    assert "-old\n\\ No newline at end of file\n+new\n\\ No newline at end of file\n" in diff


@pytest.mark.parametrize("invalid", ["return 1", "break", "await work()", "def f(a, a): pass"])
def test_preflight_rejects_non_compilable_modules(invalid: str) -> None:
    from concurrency_guard.patcher.diff_utils import validate_patch_syntax

    assert not validate_patch_syntax(invalid)


def test_skip_line_is_relative_to_input_before_imports() -> None:
    source = wallet("row.balance -= 1") + """
async def job():
    try: await work()
    except BaseException: cleanup()
"""
    report = apply_all_fixes_with_report(source)
    skip, = (item for item in report.skipped if item.rule_id == "CG-033")
    assert source.splitlines()[skip.lineno - 1].strip() == "except BaseException: cleanup()"


def test_reassigned_model_stops_tracking_old_field_updates() -> None:
    code = wallet("row = unrelated()\n    row.balance += 1")
    assert "CG-017" not in rules(code)
    assert apply_all_fixes(code) == code


def test_alias_can_observe_persistent_expression() -> None:
    code = wallet("alias = row\n    row.balance -= amount", "    return alias.balance\n")
    assert apply_all_fixes(code, rules={"CG-017"}) == code


def test_repeated_handlers_keep_distinct_input_lines() -> None:
    source = wallet("row.balance -= 1") + """
async def f():
    try: await one()
    except BaseException: cleanup()
    try: await two()
    except BaseException: cleanup()
"""
    report = apply_all_fixes_with_report(source)
    assert [s.lineno for s in report.skipped if s.rule_id == "CG-033"] == [8, 10]


def test_legacy_file_lock_alias_respects_disabled_rule(tmp_path: Path) -> None:
    config = tmp_path / ".cguard.toml"
    config.write_text('ignore = ["CG-009"]\n')
    source = 'def save():\n    with open("shared.txt", "w") as f:\n        f.write("ok")\n'
    source += "thread = threading.Thread(target=save)\n"
    assert "CG-009" in rules(source)
    assert apply_all_fixes(source, rules={"CG-008"}) != source
    path = tmp_path / "job.py"
    path.write_text(source)
    result = CliRunner().invoke(app, ["fix", str(path), "-r", "CG-008", "--write", "-c", str(config)])
    assert result.exit_code == 0
    assert path.read_text() == source
