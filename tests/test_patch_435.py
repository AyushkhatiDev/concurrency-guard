from __future__ import annotations

from pathlib import Path


def test_watch_reads_encoding_cookie(tmp_path: Path) -> None:
    from concurrency_guard.watch import _scan_files

    path = tmp_path / "job.py"
    path.write_bytes(b"# coding: latin-1\n# caf\xe9\nimport time\nasync def job(): time.sleep(1)\n")
    findings, errors = _scan_files([path])
    assert not errors and [f.rule_id for f in findings] == ["CG-025"]


def test_watch_uses_inline_suppressions(tmp_path: Path) -> None:
    from concurrency_guard.watch import _scan_files

    path = tmp_path / "job.py"
    path.write_text("import time\nasync def job():\n    time.sleep(1)  # cg:ignore[CG-025]\n")
    assert _scan_files([path]) == ([], [])


def test_watch_reports_syntax_failure(tmp_path: Path) -> None:
    from concurrency_guard.watch import _scan_files

    path = tmp_path / "bad.py"
    path.write_text("def :")
    _, errors = _scan_files([path])
    assert len(errors) == 1 and str(path) in errors[0]


def test_watch_partial_result_summary() -> None:
    from concurrency_guard.watch import WatchResult, _format_terminal_output

    result = WatchResult(1, 1, 1, [], 0, ["unreadable"])
    output = _format_terminal_output(result, colorize=False)
    assert "Scan incomplete" in output and "No concurrency issues" not in output


def test_watch_timestamp_only_change(tmp_path: Path) -> None:
    import os

    from concurrency_guard.watch import _detect_changes

    path = tmp_path / "job.py"
    path.write_text("pass")
    _, previous = _detect_changes([path], {})
    os.utime(path, (100, 100))
    assert _detect_changes([path], previous)[0] == []


def test_failed_digest_is_not_a_snapshot(tmp_path: Path) -> None:
    from unittest.mock import patch

    from concurrency_guard.watch import _snapshot_file

    path = tmp_path / "job.py"
    path.touch()
    with patch("concurrency_guard.watch._compute_sha256", return_value=""):
        assert _snapshot_file(path) is None


def test_watch_autofix_uses_enabled_rules(tmp_path: Path) -> None:
    from unittest.mock import patch

    from concurrency_guard.config import CGuardConfig
    from concurrency_guard.watch import watch_project

    job = tmp_path / "work.py"
    job.write_text("import time\nasync def job(): time.sleep(1)\n")
    (tmp_path / "clean.py").write_text("pass")
    with patch("concurrency_guard.patcher.cst_fixer.fix_file") as fix:
        watch_project(tmp_path, once=True, auto_fix=True, config=CGuardConfig(select=["CG-025"]))
    fix.assert_called_once_with(job, rules={"CG-025"}, dry_run=False, write_to_disk=True)


def test_generic_rmw_has_manual_remediation() -> None:
    from concurrency_guard.explain import explain_rule

    assert "Autofix: manual" in explain_rule("CG-008")


def test_sleep_diagnostic_has_editor_action() -> None:
    from concurrency_guard.lsp import generate_code_actions

    location = {"start": {"line": 2}, "end": {"line": 2}}
    actions = generate_code_actions("file:///job.py", "import time\nasync def job():\n    time.sleep(1)\n",
                                    [{"code": "CG-025", "range": location}], location)
    assert len(actions) == 1


def test_foreign_diagnostic_has_no_editor_action() -> None:
    from concurrency_guard.lsp import generate_code_actions

    location = {"start": {"line": 2}, "end": {"line": 2}}
    diag = {"code": "CG-025", "range": location, "source": "another-tool"}
    assert not generate_code_actions("file:///a.py", "import time\nasync def f():\n    time.sleep(1)\n",
                                     [diag], location)


def test_editor_suppression_uses_unsaved_text() -> None:
    from concurrency_guard.lsp import create_test_server

    server, _, _ = create_test_server()
    code = "# cg:ignore-file[CG-025]\nimport time\nasync def job(): time.sleep(1)\n"
    assert server._publish_diagnostics("file:///scratch.py", code) == []


def test_lsp_fragmented_transport() -> None:
    from io import BytesIO

    from concurrency_guard.lsp import encode_message, read_message

    class Fragmented(BytesIO):
        def read(self, size: int | None = -1) -> bytes:
            return super().read(3 if size is None or size < 0 else min(3, size))

    message = {"jsonrpc": "2.0", "method": "exit"}
    assert read_message(Fragmented(encode_message(message))) == message


def test_lsp_header_budget() -> None:
    from io import BytesIO

    import pytest

    from concurrency_guard.lsp import decode_header

    with pytest.raises(ValueError, match="64 KiB"):
        decode_header(BytesIO(b"X-Info: payload\r\n" * 5000 + b"Content-Length: 2\r\n\r\n"))


def test_lsp_rejects_conflicting_lengths() -> None:
    from io import BytesIO

    import pytest

    from concurrency_guard.lsp import decode_header

    with pytest.raises(ValueError, match="Content-Length"):
        decode_header(BytesIO(b"Content-Length: 4\r\nContent-Length: 2\r\n\r\n"))


def test_partial_edit_preserves_open_document() -> None:
    from concurrency_guard.lsp import create_test_server

    server, _, _ = create_test_server()
    doc = {"uri": "file:///job.py", "version": 1, "text": "pass"}
    server._handle_did_open({"textDocument": doc})
    server._handle_did_change({"textDocument": {**doc, "version": 2},
                               "contentChanges": [{"range": {}, "text": "x"}]})
    state = server._documents.get("file:///job.py")
    assert state and state.content == "pass" and state.version == 1


def test_diff_root_with_trailing_newline(tmp_path: Path) -> None:
    import subprocess

    from concurrency_guard.diff_scope import changed_python_paths

    root = tmp_path / "repo\n"
    root.mkdir()
    def git(*args: str) -> None:
        subprocess.run(["git", "-c", "user.name=Test", "-c", "user.email=test@example.com", *args],
                       cwd=root, check=True, capture_output=True)
    git("init")
    git("commit", "--allow-empty", "-m", "base")
    (root / "job.py").touch()
    git("add", ".")
    git("commit", "-m", "job")
    assert changed_python_paths(root, "HEAD^") == {root / "job.py"}


def test_watch_rejects_missing_explicit_config(tmp_path: Path) -> None:
    from typer.testing import CliRunner

    from concurrency_guard.cli import app

    result = CliRunner().invoke(app, ["watch", str(tmp_path), "--once", "--config", str(tmp_path / "absent.toml")])
    assert result.exit_code == 2


def test_watch_rejects_nonfinite_interval(tmp_path: Path) -> None:
    import pytest

    from concurrency_guard.watch import watch_project

    with pytest.raises(ValueError, match="finite"):
        watch_project(tmp_path, interval=float("nan"), once=True)


def test_sleep_fix_leaves_nested_sync_function_intact() -> None:
    from concurrency_guard.patcher.cst_fixer import apply_all_fixes

    source = "import time\nasync def job():\n    def sync():\n        time.sleep(2)\n    time.sleep(1)\n"
    patched = apply_all_fixes(source, rules={"CG-025"})
    assert "        time.sleep(2)" in patched and "    await asyncio.sleep(1)" in patched


def test_executor_argument_is_evaluated_on_event_loop() -> None:
    from concurrency_guard.scanner.ast_rules import scan_source_code

    code = "async def job():\n    await asyncio.to_thread(process, time.sleep(1))\n"
    assert "CG-025" in {f.rule_id for f in scan_source_code(code)}
    assert "CG-025" not in {f.rule_id for f in scan_source_code(code.replace("process, time.sleep(1)", "lambda: time.sleep(1)"))}


def test_asyncio_sleep_import_is_nonblocking() -> None:
    from concurrency_guard.scanner.ast_rules import scan_source_code

    code = "from asyncio import sleep\nasync def job():\n    await sleep(1)\n"
    assert "CG-025" not in {f.rule_id for f in scan_source_code(code)}


def test_cache_rule_explains_atomic_counter() -> None:
    from concurrency_guard.explain import explain_rule

    assert "memcache.incr" in explain_rule("CG-012")


def test_review_user_agent_tracks_package_version() -> None:
    from concurrency_guard import __version__
    from concurrency_guard.gh_review import USER_AGENT

    assert USER_AGENT.endswith("/" + __version__)


def test_changed_only_unborn_repository(tmp_path: Path) -> None:
    import subprocess

    from concurrency_guard.scanner.git_filter import get_changed_python_files

    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    path = tmp_path / "staged job.py"
    path.touch()
    subprocess.run(["git", "add", path.name], cwd=tmp_path, check=True)
    assert get_changed_python_files(tmp_path) == {path}


def test_sleep_rewrite_preserves_other_sleep_callable() -> None:
    from concurrency_guard.patcher.cst_fixer import apply_all_fixes

    code = ("from asyncio import sleep\nimport time\nasync def job():\n"
            "    await sleep(1)\n    time.sleep(2)\n")
    result = apply_all_fixes(code, rules={"CG-025"})
    assert "await sleep(1)" in result and "await asyncio.sleep(2)" in result
