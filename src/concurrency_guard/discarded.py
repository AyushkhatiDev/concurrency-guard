"""High-confidence detection of discarded, statically known coroutine objects."""
from __future__ import annotations

import ast
from collections import Counter
from collections.abc import Iterator
from typing import Union

from concurrency_guard.async_scope import (
    assignment_value,
    branch_binding,
    scope_nodes,
    table_binding,
)
from concurrency_guard.iterations import (
    empty_builtin,
    empty_named_range,
    invalid_range,
    strict_mismatch,
)
from concurrency_guard.runtime_keys import PREFIX

Scope = Union[ast.Module, ast.FunctionDef, ast.AsyncFunctionDef]


def _exits(body: list[ast.stmt]) -> bool:
    for stmt in body:
        if isinstance(stmt, (ast.Return, ast.Raise, ast.Continue, ast.Break)):
            return True
        if isinstance(stmt, ast.If):
            if isinstance(stmt.test, ast.Constant):
                if _exits(stmt.body if stmt.test.value else stmt.orelse):
                    return True
            elif _exits(stmt.body) and _exits(stmt.orelse):
                return True
    return False


def empty_iterable(expr: ast.expr) -> bool:
    return (isinstance(expr, (ast.Tuple, ast.List, ast.Set)) and not expr.elts
            or isinstance(expr, ast.Dict) and not expr.keys
            or isinstance(expr, ast.Constant) and expr.value in ("", b""))


def reachable_statements(body: list[ast.stmt], names: dict[str, str] | None = None) -> Iterator[ast.stmt]:
    for position, stmt in enumerate(body):
        yield stmt
        if isinstance(stmt, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
            return
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        if isinstance(stmt, ast.For) and names is not None and invalid_range(stmt, names):
            return
        if isinstance(stmt, ast.For) and names is not None and strict_mismatch(stmt, names):
            if not empty_builtin(stmt.iter, names):
                yield from reachable_statements(stmt.body, names)
            return
        if isinstance(stmt, ast.For) and (empty_iterable(stmt.iter) or (
                names is not None and (empty_builtin(stmt.iter, names)
                                       or empty_named_range(stmt.iter, names, body[position - 1] if position else None)))):
            yield from reachable_statements(stmt.orelse, names)
            if _exits(stmt.orelse):
                return
            continue
        if (isinstance(stmt, (ast.If, ast.While)) and isinstance(stmt.test, ast.Constant)
                and (isinstance(stmt, ast.If) or not stmt.test.value)):
            selected = stmt.body if stmt.test.value else stmt.orelse
            yield from reachable_statements(selected, names)
            if _exits(selected):
                return
            continue
        for _, field in ast.iter_fields(stmt):
            if isinstance(field, list) and field:
                if isinstance(field[0], ast.stmt):
                    yield from reachable_statements(field, names)
                elif isinstance(field[0], (ast.ExceptHandler, getattr(ast, "match_case", ast.ExceptHandler))):
                    for clause in field:
                        yield from reachable_statements(clause.body, names)
        if isinstance(stmt, ast.If) and _exits(stmt.body) and _exits(stmt.orelse):
            return


def scoped_statements(
    function: Union[ast.FunctionDef, ast.AsyncFunctionDef], stable: dict[str, str],
) -> Iterator[tuple[ast.stmt, dict[str, str]]]:
    """Overlay straight-line assignments until a control-flow boundary.

    The mapping is valid for the current statement only. Branch bodies
    fall back to bindings proven stable across the entire function.
    """
    direct = set(function.body)
    # Track local tables only if every read is a direct, non-mutating lookup.
    tables = {s.targets[0].id for s in function.body if isinstance(s, ast.Assign)
              and len(s.targets) == 1 and isinstance(s.targets[0], ast.Name)
              and isinstance(s.value, ast.Dict)}
    if tables:
        reads = {n.value for n in ast.walk(function) if isinstance(n, ast.Subscript)
                 and isinstance(n.ctx, ast.Load) and isinstance(n.value, ast.Name)}
        tables.difference_update(n.id for n in ast.walk(function) if isinstance(n, ast.Name)
                                 and isinstance(n.ctx, ast.Load) and n not in reads)
    current = stable.copy()
    temporary: set[str] = set()
    for stmt in function.body:
        if isinstance(stmt, (ast.Assign, ast.AnnAssign)) and stmt.value is not None:
            for slot in stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]:
                if isinstance(slot, ast.Name):
                    current[slot.id] = ""
    joined: tuple[str, str] | None = None
    for stmt in reachable_statements(function.body, stable):
        if stmt not in direct:
            yield stmt, current
            continue
        if joined is not None:
            key, target = joined
            current[key] = target
            temporary.add(key)
            joined = None
        yield stmt, current
        if isinstance(stmt, ast.If) and not any(isinstance(n, ast.NamedExpr) for n in ast.walk(stmt)):
            joined = branch_binding(stmt, current)
        if isinstance(stmt, (ast.Assign, ast.AnnAssign)) and stmt.value is not None:
            value = assignment_value(stmt.value, current)
            for slot in stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]:
                if isinstance(slot, ast.Name):
                    current[slot.id] = value if value.startswith(("asyncio.", "attrgetter:", PREFIX)) or value == "asyncio" else ""
                    if (slot.id in tables and isinstance(stmt, ast.Assign)
                            and len(stmt.targets) == 1 and isinstance(stmt.value, ast.Dict)):
                        current[slot.id] = table_binding(stmt.value, current)
                    if current[slot.id] != stable.get(slot.id):
                        temporary.add(slot.id)
                else:
                    for child in ast.walk(slot):
                        if isinstance(child, ast.Name) and isinstance(child.ctx, ast.Store):
                            current[child.id] = stable.get(child.id, "")
        elif not isinstance(stmt, (ast.Expr, ast.Pass)):
            # Invalidate possibly reassigned values without importing future bindings.
            for key in temporary:
                current[key] = ""
            temporary.clear()
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.NamedExpr):
            assignment = stmt.value
            if isinstance(assignment.target, ast.Name):
                current[assignment.target.id] = assignment_value(assignment.value, current)
                temporary.add(assignment.target.id)
                continue
        for child in ast.walk(stmt):
            if isinstance(child, ast.NamedExpr) and isinstance(child.target, ast.Name):
                current[child.target.id] = ""


def accepts_arguments(call: ast.Call, fn: ast.AsyncFunctionDef) -> bool:
    params = fn.args
    positional = [*params.posonlyargs, *params.args]
    count = 0
    for arg in call.args:
        if isinstance(arg, ast.Starred):
            if not isinstance(arg.value, (ast.Tuple, ast.List)) or any(isinstance(x, ast.Starred) for x in arg.value.elts):
                return False
            count += len(arg.value.elts)
        else:
            count += 1
    if any(kw.arg is None for kw in call.keywords):
        return False
    supplied = {p.arg for p in positional[:count]}
    keywords = {p.arg for p in [*params.args, *params.kwonlyargs]}
    if count > len(positional) and params.vararg is None:
        return False
    for kw in call.keywords:
        if kw.arg not in keywords:
            if params.kwarg is None:
                return False
        elif kw.arg in supplied:
            return False
        elif kw.arg:
            supplied.add(kw.arg)
    required = {p.arg for p in positional[:len(positional) - len(params.defaults)]}
    required.update(p.arg for p, default in zip(params.kwonlyargs, params.kw_defaults) if default is None)
    return required <= supplied


def coroutine_scopes(module: ast.Module, callbacks: dict[ast.Name, ast.AsyncFunctionDef] | None = None) -> Iterator[tuple[Scope, dict[ast.Call, ast.AsyncFunctionDef]]]:
    if not any(isinstance(node, ast.AsyncFunctionDef) and not node.decorator_list for node in ast.walk(module)):
        return
    externally_bound = {name for node in ast.walk(module) if isinstance(node, (ast.Global, ast.Nonlocal))
                        for name in node.names}

    def inspect(scope: Scope, inherited: dict[str, ast.AsyncFunctionDef]) -> Iterator[tuple[Scope, dict[ast.Call, ast.AsyncFunctionDef]]]:
        local = list(scope_nodes(scope))
        writes: Counter[str] = Counter()
        if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
            args = scope.args
            writes.update(arg.arg for arg in [*args.posonlyargs, *args.args, *args.kwonlyargs,
                                              args.vararg, args.kwarg] if arg is not None)
        for node in local:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                writes[node.name] += 1
            elif isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
                writes[node.id] += 1
            elif isinstance(node, (ast.Import, ast.ImportFrom)):
                writes.update(alias.asname or alias.name.partition(".")[0] for alias in node.names)
            elif isinstance(node, ast.NamedExpr) and isinstance(node.target, ast.Name):
                writes[node.target.id] += 1
            elif type(node).__name__ in {"MatchAs", "MatchStar", "MatchMapping"}:
                capture = getattr(node, "name", None) or getattr(node, "rest", None)
                if capture:
                    writes[capture] += 1
            elif isinstance(node, ast.ExceptHandler) and node.name:
                writes[node.name] += 1
        visible = {name: target for name, target in inherited.items() if not writes[name]}
        definitions = {n.name: n for n in scope.body if isinstance(n, ast.AsyncFunctionDef)
                       and n.name not in externally_bound and writes[n.name] == 1 and not n.decorator_list
                       and not any(isinstance(child, (ast.Yield, ast.YieldFrom)) for child in scope_nodes(n))}
        if writes["*"]:
            visible.clear()
            definitions.clear()
        visible.update(definitions)
        available_after = {name: fn.lineno for name, fn in definitions.items()}
        for stmt in scope.body:
            if isinstance(stmt, (ast.Assign, ast.AnnAssign)) and isinstance(stmt.value, ast.Name):
                source = stmt.value.id
                if source in visible and available_after.get(source, 0) < stmt.lineno:
                    targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
                    for target_name in targets:
                        if (isinstance(target_name, ast.Name) and writes[target_name.id] == 1
                                and target_name.id not in externally_bound):
                            visible[target_name.id] = visible[source]
                            available_after[target_name.id] = stmt.lineno
        calls = {}
        for expr in local:
            if (callbacks is not None and isinstance(expr, ast.Name) and isinstance(expr.ctx, ast.Load)
                    and expr.id in visible and available_after.get(expr.id, 0) < expr.lineno):
                callbacks[expr] = visible[expr.id]
            if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Name):
                target = visible.get(expr.func.id)
                if target and available_after.get(expr.func.id, 0) < expr.lineno and accepts_arguments(expr, target):
                    calls[expr] = target
        yield scope, calls
        for node in reachable_statements(scope.body):
            if isinstance(node, ast.ClassDef):
                for member in node.body:
                    if isinstance(member, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        yield from inspect(member, visible)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                yield from inspect(node, visible)

    yield from inspect(module, {})


def discarded_calls(module: ast.Module) -> Iterator[tuple[ast.Call, ast.AsyncFunctionDef, str]]:
    """Yield discarded calls with their resolved definition and enclosing scope."""
    for scope, calls in coroutine_scopes(module):
        caller = scope.name if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)) else "<module>"
        for call, definition in discarded_in_scope(scope, calls):
            yield call, definition, caller


def discarded_in_scope(scope: Scope, calls: dict[ast.Call, ast.AsyncFunctionDef]) -> Iterator[tuple[ast.Call, ast.AsyncFunctionDef]]:
    for stmt in reachable_statements(scope.body):
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call) and stmt.value in calls:
            yield stmt.value, calls[stmt.value]
