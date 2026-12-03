"""Audit regressions exercised through scanner and fixer entry points."""
from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from concurrency_guard.cache.file_cache import FileCache
from concurrency_guard.cache.manager import compute_rules_hash
from concurrency_guard.cli import app
from concurrency_guard.engine import ParsedModule, scan_project_parallel
from concurrency_guard.patcher.cst_fixer import apply_all_fixes_with_report, fix_file
from concurrency_guard.scanner.ast_rules import ASTFinding, scan_source_code
from concurrency_guard.scanner.suppression import SuppressionFilter

SLEEP = "import time\nasync def run():\n    time.sleep(1)\n"


@pytest.mark.parametrize("encoding", ["utf-8-sig", "latin-1"])
@pytest.mark.parametrize("cli", [False, True])
def test_fix_preserves_file_bytes(tmp_path: Path, encoding: str, cli: bool) -> None:
    path = tmp_path / "task.py"
    prefix = f"# coding: {encoding}\r\n# café\r\n"
    path.write_bytes((prefix + SLEEP.replace("\n", "\r\n")).encode(encoding))

    def write() -> None:
        if cli:
            result = CliRunner().invoke(app, ["fix", str(path), "--write", "--rule", "CG-025"])
            assert result.exit_code == 0, result.exception
        else:
            fix_file(path, rules={"CG-025"})

    write()
    data = path.read_bytes()
    assert prefix in data.decode(encoding)
    assert "await asyncio.sleep" in data.decode(encoding)
    assert b"\n" not in data.replace(b"\r\n", b"")
    write()
    assert path.read_bytes() == data


def test_pragma_matches_header_not_entire_function_body(tmp_path: Path) -> None:
    path = tmp_path / "service.py"
    filt = SuppressionFilter()
    filt.parse_source("@decorator(\n    value,  # cguard: ignore[CG-006]\n)\nasync def one():\n"
                      "    pass\nasync def two():\n    pass  # cguard: ignore[CG-006]\n", path)
    assert filt.should_suppress("CG-006", path, 4, 5)
    assert not filt.should_suppress("CG-006", path, 6, 7)


def test_lock_in_argument_does_not_lock_receiver() -> None:
    source = ("def debit():\n    with transaction.atomic():\n        obj = Wallet.objects.get(id=Other.objects.select_for_update().get().id)\n"
              "        obj.balance -= 1\n        obj.save()\n")
    assert "CG-016" in {f.rule_id for f in scan_source_code(source)}
    locked = source.replace("Wallet.objects.get", "Wallet.objects.select_for_update().get")
    assert "CG-016" not in {f.rule_id for f in scan_source_code(locked)}


def test_dynamic_paths_and_async_io_require_manual_fix() -> None:
    for header, path in [("async def write():", "'report.txt'"), ("def write():", "choose_path()")]:
        code = f"{header}\n    with open({path}, 'w') as stream:\n        stream.write('x')\n"
        code += "thread = threading.Thread(target=write)\n"
        result = apply_all_fixes_with_report(code, rules={"CG-009"})
        assert result.code == code
        assert result.skipped


def test_cache_preserves_paths_and_recovers_from_malformed_member(tmp_path: Path) -> None:
    files = [tmp_path / f"{name}.py" for name in ("first", "second")]
    for path in files:
        path.write_text(SLEEP)
    cache = FileCache(tmp_path / "cache")
    for path in files:
        findings = scan_project_parallel([path], cache_manager=cache)
        assert {f.filename for f in findings} == {str(path)}
    for entry in cache.cache_dir.glob("*.json"):
        entry.write_text(json.dumps([None]))
    assert scan_project_parallel(files, cache_manager=cache) == scan_project_parallel(files)


def test_cache_uses_parsed_snapshot(tmp_path: Path) -> None:
    path = tmp_path / "changed.py"
    path.write_text(SLEEP)
    old = ParsedModule.from_file(path)
    assert old
    path.write_text("pass\n")
    cache = FileCache(tmp_path / "cache")
    assert scan_project_parallel([path], parsed_modules={path: old}, cache_manager=cache)
    assert scan_project_parallel([path], cache_manager=cache) == []


def test_custom_rules_hash_preserves_configuration(tmp_path: Path) -> None:
    path = tmp_path / "rules.yml"
    path.write_text("rules: []")
    base = compute_rules_hash(path, [], {"ignore": []})
    assert base != compute_rules_hash(path, [], {"ignore": ["CG-001"]})
    assert base != compute_rules_hash(path, [], {"ignore": []}, ignore_pragma=True)


@pytest.mark.parametrize("jobs", [1, 4])
def test_partial_repo_scan_recovers(tmp_path: Path, jobs: int) -> None:
    for name, data in {
        "ok": SLEEP.encode(), "broken": b"def :", "binary": b"\0\xff", "empty": b"",
        "deep": b"def f():\n    return " + b"1+" * 1100 + b"1\n",
        "generated": b"x = 1\n" * 5000,
    }.items():
        (tmp_path / f"{name}.py").write_bytes(data)
    (tmp_path / "gone.py").symlink_to(tmp_path / "missing")
    result = CliRunner().invoke(app, ["scan", str(tmp_path), "--format", "json", "--no-cache", "--jobs", str(jobs)])
    assert result.exit_code == 1, result.exception
    assert [f["rule_id"] for f in json.loads(result.stdout)["findings"]] == ["CG-025"]


def test_same_named_methods_keep_distinct_taint_flows(tmp_path: Path) -> None:
    from concurrency_guard.scanner.call_graph import build_call_graph
    from concurrency_guard.scanner.taint_tracker import find_tainted_shared_state_mutations

    path = tmp_path / "workers.py"
    path.write_text("shared = []\nclass A:\n    async def run(self):\n        ref = shared\n"
                    "        ref.append(1)\nclass B:\n    async def run(self):\n        pass\n")
    findings = find_tainted_shared_state_mutations([path], build_call_graph([path]))
    assert {f.lineno for f in findings} == {5}


def test_sqlite_corrupt_result_isolated(tmp_path: Path) -> None:
    import sqlite3

    from concurrency_guard.cache.manager import CacheManager

    db = tmp_path / "cache.db"
    cache = CacheManager(db, "test", "test")
    a, b = tmp_path / "a.py", tmp_path / "b.py"
    for path in (a, b):
        path.write_text("pass")
        cache.update_cache(path, [])
    with sqlite3.connect(db) as conn:
        conn.execute("UPDATE file_cache SET scan_results_json = ? WHERE filepath = ?", ("{", str(a)))
    assert cache.get_cached_findings(a) is None
    assert cache.get_cached_findings(b) == []


def test_cloud_dry_run_retains_normalized_lines(tmp_path: Path) -> None:
    path = tmp_path / "app.py"
    raw = SLEEP.replace("\n", "\r\n").encode()
    path.write_bytes(raw)
    patch = fix_file(path, dry_run=True)
    assert patch.modified and "\r" not in patch.code
    assert path.read_bytes() == raw


def test_fixer_declines_new_diagnostic(monkeypatch: pytest.MonkeyPatch) -> None:
    from concurrency_guard.patcher import cst_fixer

    def analyze(source: str) -> list[ASTFinding]:
        findings = scan_source_code(source)
        if "await asyncio.sleep(" in source:
            findings.extend(scan_source_code("def unlock():\n    redis.delete('lock:token')\n"))
        return findings

    monkeypatch.setattr(cst_fixer, "scan_source_code", analyze)
    report = apply_all_fixes_with_report(SLEEP, rules={"CG-025"})
    assert report.code == SLEEP and any("new finding" in skip.reason for skip in report.skipped)


def test_partial_parse_map_scans_remaining_files(tmp_path: Path) -> None:
    clean, unsafe = tmp_path / "a.py", tmp_path / "b.py"
    clean.write_text("pass")
    unsafe.write_text(SLEEP)
    parsed = ParsedModule.from_file(clean)
    assert parsed
    actual = scan_project_parallel([clean, unsafe], parsed_modules={clean: parsed})
    assert [f.rule_id for f in actual] == ["CG-025"]
