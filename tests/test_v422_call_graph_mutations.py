"""Regression tests for CallGraph keyword query arguments and container mutations."""

from __future__ import annotations

import ast

from concurrency_guard.scanner.call_graph import analyze_module_functions


def test_call_graph_tracks_keyword_statement_locks() -> None:
    source = """
from sqlalchemy import select

async def fetch_locked(db, uid: int):
    res = await db.execute(statement=select(Wallet).where(Wallet.id == uid).with_for_update())
    return res.scalar_one()

async def fetch_unlocked(db, uid: int):
    res = await db.execute(statement=select(Wallet).where(Wallet.id == uid))
    return res.scalar_one()
"""
    summaries = analyze_module_functions(ast.parse(source))
    assert summaries["fetch_locked"].returns_locked_entity is True
    assert summaries["fetch_unlocked"].returns_unlocked_entity is True


def test_call_graph_tracks_annassign_delete_and_deque_mutations() -> None:
    source = """
def mutate_ann(entity):
    entity.balance: int = 0

def mutate_del(items):
    del items[0]

def mutate_deque(queue):
    queue.popleft()
"""
    summaries = analyze_module_functions(ast.parse(source))
    assert "entity" in summaries["mutate_ann"].mutated_param_names
    assert "items" in summaries["mutate_del"].mutated_param_names
    assert "queue" in summaries["mutate_deque"].mutated_param_names
