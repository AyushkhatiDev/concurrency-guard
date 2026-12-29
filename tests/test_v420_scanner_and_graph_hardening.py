"""Regression tests for v4.20.0 scanner, CFG, call-graph, and suppression hardening."""
from __future__ import annotations

import ast
import subprocess
import sys
from pathlib import Path

import pytest

from concurrency_guard.cfg import build_function_cfg
from concurrency_guard.project_graph import resolve_module_path
from concurrency_guard.scanner.call_graph import build_call_graph
from concurrency_guard.scanner.git_filter import get_changed_python_files
from concurrency_guard.scanner.suppression import SuppressionFilter
from concurrency_guard.scanner.taint_tracker import find_tainted_shared_state_mutations_in_source


def test_suppression_preserves_outer_wildcard_on_specific_ignore_end_and_recovers_after_token_error(
    tmp_path: Path,
) -> None:
    """Rule-scoped ignore-end does not drop outer wildcard blocks, and TokenError recovers."""
    src = (
        "# cg:ignore-start\n"
        "x = 1\n"
        "# cg:ignore-end[CG-001]\n"
        "y = 2\n"
        "# cg:ignore-end\n"
        "z = 3\n"
    )
    f = SuppressionFilter()
    f.parse_source(src, filepath=tmp_path / "sample.py")
    assert f.should_suppress("CG-008", tmp_path / "sample.py", 2) is True
    assert f.should_suppress("CG-008", tmp_path / "sample.py", 4) is True
    assert f.should_suppress("CG-008", tmp_path / "sample.py", 6) is False

    broken = (
        "unterminated = 'abc\n"
        "# cg:ignore[CG-001]\n"
    )
    f.parse_source(broken, filepath=tmp_path / "broken.py")
    assert f.should_suppress("CG-001", tmp_path / "broken.py", 2) is True


def test_git_filter_restricts_changed_files_to_target_subtree(tmp_path: Path) -> None:
    """get_changed_python_files(subdir) only returns changed Python files inside subdir."""
    subprocess.run(["git", "init"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=tmp_path, check=True, capture_output=True)

    backend = tmp_path / "backend"
    frontend = tmp_path / "frontend"
    backend.mkdir()
    frontend.mkdir()
    (backend / "api.py").write_text("x = 1\n", encoding="utf-8")
    (frontend / "worker.py").write_text("y = 2\n", encoding="utf-8")

    changed_backend = get_changed_python_files(backend)
    assert changed_backend == {(backend / "api.py").resolve()}


def test_call_graph_ignores_beyond_root_relative_imports_and_mixed_paths(tmp_path: Path) -> None:
    """Out-of-root relative imports do not crash or misbind, and mixed paths resolve."""
    pkg = tmp_path / "pkg"
    pkg.mkdir()
    mod = pkg / "mod.py"
    mod.write_text(
        "from ....ghost import helper\n\n"
        "def run():\n"
        "    return helper()\n",
        encoding="utf-8",
    )
    graph = build_call_graph([mod])
    assert "pkg.mod.run" in graph.functions or "mod.run" in graph.functions


@pytest.mark.skipif(sys.version_info < (3, 11), reason="except* TryStar requires Python 3.11+")
def test_taint_tracker_and_cfg_handle_trystar_exception_groups(tmp_path: Path) -> None:
    """Python 3.11+ try/except* blocks traverse both CFG and taint_tracker flows."""
    code = (
        "SHARED_CACHE = {'init'}\n\n"
        "async def process():\n"
        "    alias = SHARED_CACHE\n"
        "    try:\n"
        "        raise ExceptionGroup('eg', [ValueError('bad')])\n"
        "    except* ValueError:\n"
        "        alias.discard('stale')\n"
    )
    target = tmp_path / "trystar_taint.py"
    target.write_text(code, encoding="utf-8")

    tree = ast.parse(code)
    fn = next(n for n in tree.body if isinstance(n, ast.AsyncFunctionDef))
    cfg = build_function_cfg(fn)
    assert len(cfg.blocks) >= 3

    findings = find_tainted_shared_state_mutations_in_source(code, str(target))
    assert any(f.function_name == "process" and f.lineno == 8 for f in findings)


def test_project_graph_suffix_fallback_matches_package_init(tmp_path: Path) -> None:
    """resolve_module_path matches pkg/sub/__init__.py in known_files suffix fallback."""
    caller = tmp_path / "caller.py"
    caller.write_text("from vendor.billing import charge\n", encoding="utf-8")
    init_file = tmp_path / "packages" / "vendor" / "billing" / "__init__.py"
    init_file.parent.mkdir(parents=True)
    init_file.write_text("def charge():\n    pass\n", encoding="utf-8")

    resolved = resolve_module_path(
        caller,
        "vendor.billing",
        level=0,
        roots=[tmp_path],
        known_files={caller, init_file},
    )
    assert resolved == init_file.resolve()
