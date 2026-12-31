"""Track native coroutine allocations and their first consumption within a function."""
from __future__ import annotations

import ast
from collections.abc import Iterator
from dataclasses import dataclass, field

from concurrency_guard.async_rules import MAX_SESSION_PATHS, task_coroutine
from concurrency_guard.async_scope import qualified, scope_nodes


@dataclass
class _State:
    bindings: dict[str, ast.Call] = field(default_factory=dict)
    consumed: dict[ast.Call, ast.expr] = field(default_factory=dict)
    groups: set[str] = field(default_factory=set)

    def copy(self) -> _State:
        return _State(self.bindings.copy(), self.consumed.copy(), self.groups.copy())


def reused_coroutines(
    function: ast.AsyncFunctionDef, calls: dict[ast.Call, ast.AsyncFunctionDef], aliases: dict[str, str],
) -> Iterator[tuple[ast.Call, ast.expr, ast.expr]]:
    results: dict[tuple[ast.Call, ast.expr], ast.expr] = {}

    def allocation(expr: ast.expr | None, state: _State) -> ast.Call | None:
        if isinstance(expr, ast.NamedExpr):
            return allocation(expr.value, state)
        if isinstance(expr, ast.Call) and expr in calls:
            return expr
        if isinstance(expr, ast.Name):
            return state.bindings.get(expr.id)
        return None

    def consume(expr: ast.expr, site: ast.expr, state: _State) -> None:
        origin = allocation(expr, state)
        if origin is None:
            return
        first = state.consumed.setdefault(origin, site)
        if first is not site:
            results.setdefault((origin, site), first)

    def inspect(expr: ast.expr, state: _State) -> None:
        if isinstance(expr, ast.NamedExpr) and isinstance(expr.target, ast.Name):
            inspect(expr.value, state)
            origin = allocation(expr.value, state)
            state.bindings.pop(expr.target.id, None)
            state.groups.discard(expr.target.id)
            if origin is not None:
                state.bindings[expr.target.id] = origin
        elif isinstance(expr, ast.Await):
            inspect(expr.value, state)
            consume(expr.value, expr, state)
            value = expr.value
            if isinstance(value, ast.Call) and qualified(value.func, aliases) == "asyncio.wait_for":
                target = value.args[0] if value.args else next((kw.value for kw in value.keywords if kw.arg == "fut"), None)
                if target is not None:
                    consume(target, expr, state)
        elif isinstance(expr, ast.Call):
            arguments = [*expr.args, *(kw.value for kw in expr.keywords)]
            overwritten = {child.target.id for arg in arguments for child in ast.walk(arg)
                           if isinstance(child, ast.NamedExpr) and isinstance(child.target, ast.Name)}
            for arg in arguments:
                inspect(arg, state)
            if not overwritten or len(arguments) == 1 and isinstance(arguments[0], ast.NamedExpr):
                schedule(expr, state)
        elif isinstance(expr, (ast.BoolOp, ast.IfExp, ast.Lambda, ast.GeneratorExp, ast.ListComp, ast.SetComp, ast.DictComp)):
            # A conditional write can invalidate identity even when only one arm executes.
            for child in ast.walk(expr):
                if isinstance(child, ast.NamedExpr) and isinstance(child.target, ast.Name):
                    state.bindings.pop(child.target.id, None)
                    state.groups.discard(child.target.id)
        else:
            for child in ast.iter_child_nodes(expr):
                if isinstance(child, ast.expr):
                    inspect(child, state)

    def schedule(expr: ast.Call, state: _State) -> None:
        callee = qualified(expr.func, aliases)
        if callee in {"asyncio.shield", "asyncio.ensure_future"}:
            parameter = "arg" if callee == "asyncio.shield" else "coro_or_future"
            target = expr.args[0] if expr.args else next((kw.value for kw in expr.keywords if kw.arg == parameter), None)
            if target is not None:
                consume(target, expr, state)
        elif callee == "asyncio.gather":
            for arg in expr.args:
                if isinstance(arg, ast.Starred) and isinstance(arg.value, (ast.Tuple, ast.List)):
                    for item in arg.value.elts:
                        consume(item, expr, state)
                else:
                    consume(arg, expr, state)
        elif (
            callee in {"asyncio.create_task", "asyncio.loop.create_task"}
            or isinstance(expr.func, ast.Attribute) and expr.func.attr == "create_task"
            and isinstance(expr.func.value, ast.Name) and expr.func.value.id in state.groups
        ):
            coro = task_coroutine(expr)
            if coro is not None:
                consume(coro, expr, state)

    decisions: dict[str, bool] = {}

    def predicate(test: ast.expr) -> tuple[str, bool] | None:
        if isinstance(test, ast.Name):
            return test.id, True
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not) and isinstance(test.operand, ast.Name):
            return test.operand.id, False
        return None

    def block(body: list[ast.stmt], state: _State) -> bool:
        for stmt in body:
            if isinstance(stmt, ast.If):
                inspect(stmt.test, state)
                if isinstance(stmt.test, ast.Constant):
                    if not block(stmt.body if stmt.test.value else stmt.orelse, state):
                        return False
                    continue
                key = predicate(stmt.test)
                if key and key[0] in decisions:
                    if not block(stmt.body if decisions[key[0]] == key[1] else stmt.orelse, state):
                        return False
                    continue
                left = state.copy()
                right = state.copy()
                continuing = [side for side, branch in ((left, stmt.body), (right, stmt.orelse))
                              if block(branch, side)]
                if not continuing:
                    return False
                state.groups = set.intersection(*(side.groups for side in continuing))
                state.bindings = {k: v for k, v in continuing[0].bindings.items()
                                  if all(side.bindings.get(k) is v for side in continuing)}
                state.consumed = {k: v for k, v in continuing[0].consumed.items()
                                  if all(k in side.consumed for side in continuing)}
            elif isinstance(stmt, (ast.AsyncWith, ast.With)):
                outer_groups = state.groups.copy()
                for item in stmt.items:
                    inspect(item.context_expr, state)
                    if isinstance(item.optional_vars, ast.Name):
                        name = item.optional_vars.id
                        state.bindings.pop(name, None)
                        state.groups.discard(name)
                        if (isinstance(stmt, ast.AsyncWith) and isinstance(item.context_expr, ast.Call)
                                and qualified(item.context_expr.func, aliases) == "asyncio.TaskGroup"):
                            state.groups.add(name)
                continues = block(stmt.body, state)
                state.groups.intersection_update(outer_groups)
                if not continues:
                    return False
            elif isinstance(stmt, ast.Try) or hasattr(ast, "TryStar") and isinstance(stmt, ast.TryStar):
                success = state.copy()
                if block(stmt.body, success):
                    block(stmt.orelse, success)
                uncertain = state.copy()
                for child in ast.walk(stmt):
                    if isinstance(child, ast.Name) and isinstance(child.ctx, (ast.Store, ast.Del)):
                        uncertain.bindings.pop(child.id, None)
                        uncertain.groups.discard(child.id)
                for handler in stmt.handlers:
                    caught = uncertain.copy()
                    if handler.name:
                        caught.bindings.pop(handler.name, None)
                        caught.groups.discard(handler.name)
                    block(handler.body, caught)
                block(stmt.finalbody, uncertain)
                state.bindings.clear()
                state.groups.clear()
            elif isinstance(stmt, (ast.For, ast.AsyncFor, ast.While)):
                inside = state.copy()
                if isinstance(stmt, (ast.For, ast.AsyncFor)):
                    for target in ast.walk(stmt.target):
                        if isinstance(target, ast.Name) and isinstance(target.ctx, ast.Store):
                            inside.bindings.pop(target.id, None)
                empty = (
                    isinstance(stmt, ast.For)
                    and (
                        (isinstance(stmt.iter, (ast.Tuple, ast.List, ast.Set)) and not stmt.iter.elts)
                        or (isinstance(stmt.iter, ast.Dict) and not stmt.iter.keys)
                        or (isinstance(stmt.iter, ast.Constant) and stmt.iter.value in ("", b""))
                    )
                )
                if not empty and not (isinstance(stmt, ast.While) and isinstance(stmt.test, ast.Constant) and not stmt.test.value):
                    block(stmt.body, inside)
                for child in ast.walk(stmt):
                    if isinstance(child, ast.Name) and isinstance(child.ctx, (ast.Store, ast.Del)):
                        state.bindings.pop(child.id, None)
                        state.groups.discard(child.id)
                block(stmt.orelse, state.copy())
            elif isinstance(stmt, ast.Assert):
                if isinstance(stmt.test, ast.Constant) and not stmt.test.value:
                    return False
                for child in ast.walk(stmt.test):
                    if isinstance(child, ast.NamedExpr) and isinstance(child.target, ast.Name):
                        state.bindings.pop(child.target.id, None)
            elif isinstance(stmt, ast.Delete):
                for child in ast.walk(stmt):
                    if isinstance(child, ast.Name) and isinstance(child.ctx, ast.Del):
                        state.bindings.pop(child.id, None)
                        state.groups.discard(child.id)
            elif isinstance(stmt, ast.Expr):
                inspect(stmt.value, state)
            elif isinstance(stmt, (ast.Assign, ast.AnnAssign)):
                if stmt.value is None:
                    continue
                inspect(stmt.value, state)
                origin = allocation(stmt.value, state)
                group_alias = isinstance(stmt.value, ast.Name) and stmt.value.id in state.groups
                targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
                for target in targets:
                    if isinstance(target, (ast.Tuple, ast.List)):
                        for part in ast.walk(target):
                            if isinstance(part, ast.Name) and isinstance(part.ctx, ast.Store):
                                state.bindings.pop(part.id, None)
                                state.groups.discard(part.id)
                    elif isinstance(target, ast.Name):
                        state.groups.discard(target.id)
                        if group_alias:
                            state.groups.add(target.id)
                        state.bindings.pop(target.id, None)
                        if origin is not None:
                            state.bindings[target.id] = origin
            elif hasattr(ast, "Match") and isinstance(stmt, ast.Match):
                inspect(stmt.subject, state)
                continuing = []
                for case in stmt.cases:
                    arm = state.copy()
                    for pat in ast.walk(case.pattern):
                        capture = getattr(pat, "name", None) or getattr(pat, "rest", None)
                        if isinstance(capture, str):
                            arm.bindings.pop(capture, None)
                            arm.groups.discard(capture)
                    if case.guard:
                        inspect(case.guard, arm)
                    if block(case.body, arm):
                        continuing.append(arm)
                last = stmt.cases[-1] if stmt.cases else None
                is_wildcard = (
                    last is not None
                    and last.guard is None
                    and isinstance(last.pattern, ast.MatchAs)
                    and last.pattern.pattern is None
                )
                if not is_wildcard:
                    continuing.append(state.copy())
                if not continuing:
                    return False
                state.groups = set.intersection(*(side.groups for side in continuing))
                state.bindings = {
                    k: v
                    for k, v in continuing[0].bindings.items()
                    if all(side.bindings.get(k) is v for side in continuing)
                }
                state.consumed = {
                    k: v
                    for k, v in continuing[0].consumed.items()
                    if all(k in side.consumed for side in continuing)
                }
            elif isinstance(stmt, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
                if isinstance(stmt, ast.Return) and stmt.value:
                    inspect(stmt.value, state)
                return False
            elif not isinstance(stmt, ast.Pass):
                state.bindings.clear()
                state.groups.clear()
        return True

    nodes = list(scope_nodes(function))
    if not any(isinstance(n, (ast.Assign, ast.AnnAssign, ast.NamedExpr)) and isinstance(n.value, ast.Call)
               and n.value in calls for n in nodes):
        return
    writes = {n.id for n in nodes if isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del))}
    guards = list(dict.fromkeys(key[0] for n in nodes if isinstance(n, ast.If)
                                and (key := predicate(n.test)) and key[0] not in writes))
    guards = guards[:MAX_SESSION_PATHS.bit_length() - 1]
    for mask in range(1 << len(guards)):
        decisions = {name: bool(mask & (1 << index)) for index, name in enumerate(guards)}
        block(function.body, _State())
    for (origin, reuse), first in results.items():
        yield origin, first, reuse
