"""Bounded path facts for dynamic asyncio calls, without executing application code."""
from __future__ import annotations

import ast
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Union

from concurrency_guard.async_scope import _TRACKED, _member, qualified, stable_names
from concurrency_guard.runtime_keys import PREFIX, literal_key

MAX_VALUES = 32
MAX_STATES = 128
UNKNOWN = frozenset({""})
Values = frozenset[str]
Function = Union[ast.FunctionDef, ast.AsyncFunctionDef]
RUNNERS = {"asyncio.run", "asyncio.loop.run_forever", "asyncio.loop.run_until_complete",
           "asyncio.Runner.instance.run"}
LAUNCHERS = {"asyncio.create_task", "asyncio.loop.create_task"}


@dataclass
class State:
    values: dict[str, Values] = field(default_factory=dict)
    excluded: dict[str, set[str]] = field(default_factory=dict)
    tables: dict[str, dict[str, Values]] = field(default_factory=dict)
    reachable: bool = True

    def copy(self) -> State:
        return State(self.values.copy(), self.excluded.copy(), self.tables.copy(), self.reachable)

    def restrict(self, key: str, choices: Values, positive: bool) -> None:
        old = self.values.get(key, UNKNOWN)
        forbidden = self.excluded.get(key, set())
        if positive:
            remaining = (choices if "" in old else choices & old) - forbidden
        else:
            self.excluded[key] = forbidden.union(choices)
            remaining = old - choices
        self.values[key] = remaining
        self.reachable &= bool(remaining)


def narrow(test: ast.expr, state: State, truth: bool) -> None:
    if isinstance(test, ast.Constant):
        state.reachable &= bool(test.value) == truth
        return
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        narrow(test.operand, state, not truth)
        return
    if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.And) == truth:
        for part in test.values:
            narrow(part, state, truth)
        return
    if not isinstance(test, ast.Compare) or len(test.ops) != 1:
        return
    left, right, op = test.left, test.comparators[0], test.ops[0]
    if isinstance(op, (ast.Eq, ast.NotEq)):
        if isinstance(right, ast.Name):
            left, right = right, left
        if isinstance(left, ast.Name) and isinstance(right, ast.Constant) and isinstance(right.value, str):
            state.restrict(left.id, frozenset({PREFIX + right.value}), truth == isinstance(op, ast.Eq))
    elif (isinstance(op, (ast.In, ast.NotIn)) and isinstance(left, ast.Name)
          and isinstance(right, (ast.List, ast.Tuple, ast.Set)) and len(right.elts) <= MAX_VALUES):
        items = [PREFIX + e.value for e in right.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)]
        if len(items) == len(right.elts):
            state.restrict(left.id, frozenset(items), truth == isinstance(op, ast.In))
