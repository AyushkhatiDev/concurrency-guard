"""Regression tests for scanner.call_graph comprehension shared names and Delete/discard mutators."""

from __future__ import annotations

from pathlib import Path

from concurrency_guard.scanner.call_graph import build_call_graph


def test_scanner_call_graph_tracks_comprehension_delete_and_discard(tmp_path: Path) -> None:
    mod = tmp_path / "svc.py"
    mod.write_text(
        "ITEMS = {x for x in range(3)}\n"
        "MAP = {x: x for x in range(3)}\n"
        "def drop_one(k: int) -> None:\n"
        "    ITEMS.discard(k)\n"
        "def drop_map(k: int) -> None:\n"
        "    del MAP[k]\n",
        encoding="utf-8",
    )
    graph = build_call_graph([mod], roots=[tmp_path])
    assert "svc.drop_one" in graph.shared_mutations
    assert "svc.drop_map" in graph.shared_mutations
