from pathlib import Path

import pytest

from concurrency_guard.cache.manager import compute_cache_key, dict_to_finding


def test_cache_component_boundaries() -> None:
    assert compute_cache_key(b"a1", "2", "rules") != compute_cache_key(b"a", "12", "rules")


def test_cached_range_must_be_ordered() -> None:
    with pytest.raises(ValueError):
        dict_to_finding({"rule_id": "CG-031", "lineno": 5, "end_lineno": 2})


def test_cached_evidence_coordinates() -> None:
    with pytest.raises(ValueError):
        dict_to_finding({"rule_id": "CG-031", "evidence": [{"line": 0, "column": -1, "message": "site", "file": "job.py"}]})


def test_locked_database_is_not_corruption() -> None:
    import sqlite3

    from concurrency_guard.cache.manager import CacheManager

    assert not CacheManager._is_corruption(sqlite3.OperationalError("database is locked"))
    assert CacheManager._is_corruption(sqlite3.DatabaseError("file is not a database"))


def test_clear_unavailable_cache_directory(tmp_path: Path) -> None:
    from concurrency_guard.cache.file_cache import FileCache

    path = tmp_path / "cache"
    path.touch()
    assert FileCache(path).clear() == 0


def test_baseline_respects_source_cookie(tmp_path: Path) -> None:
    from concurrency_guard.baseline import get_finding_source_snippet
    from concurrency_guard.scanner.ast_rules import ASTFinding

    path = tmp_path / "source.py"
    path.write_bytes("# coding: latin-1\nvalue = 'café'\n".encode("latin-1"))
    finding = ASTFinding("CG-001", str(path), 2, "f", "message", "")
    assert get_finding_source_snippet(finding)[0] == "value = 'café'"


def test_graph_resolution_cache_respects_packages(tmp_path: Path) -> None:
    from concurrency_guard.project_graph import ProjectSymbolGraph

    paths: list[Path] = []
    for package in ("a", "b"):
        root = tmp_path / package
        root.mkdir()
        (root / "peer.py").touch()
        (root / "caller.py").write_text("from .peer import work")
        paths.extend(root.glob("*.py"))
    graph = ProjectSymbolGraph.build(paths, roots=[tmp_path])
    for package in ("a", "b"):
        root = tmp_path / package
        assert graph.get_imported_files(root / "caller.py") == {root / "peer.py"}


def test_graph_does_not_guess_between_ambiguous_modules(tmp_path: Path) -> None:
    from concurrency_guard.project_graph import resolve_module_path

    known = {tmp_path / package / "worker.py" for package in ("a", "b")}
    assert resolve_module_path(tmp_path / "root.py", "worker", roots=[tmp_path], known_files=known) is None


def test_baseline_form_feed_preserves_anchor(tmp_path: Path) -> None:
    from concurrency_guard.baseline import get_finding_source_snippet
    from concurrency_guard.scanner.ast_rules import ASTFinding

    path = tmp_path / "source.py"
    path.write_text("# heading\fcontinued\nwork()")
    finding = ASTFinding("CG-033", str(path), 2, "f", "message", "")
    assert get_finding_source_snippet(finding)[0] == "work()"
