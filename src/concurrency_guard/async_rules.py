"""Static checks for structured concurrency."""
from __future__ import annotations

import ast
from collections.abc import Callable, Iterator
from typing import cast

from concurrency_guard.async_scope import qualified, stable_names


def local_nodes(root: ast.AST) -> Iterator[ast.AST]:
    for child in ast.iter_child_nodes(root):
        if not isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            yield child
            yield from local_nodes(child)


def asyncio_names(module: ast.AST) -> dict[str, str]:
    if isinstance(module, ast.Module):
        return stable_names(module, {"asyncio": "asyncio"})
    return {"asyncio": "asyncio"}


def session_symbols(module: ast.AST | None) -> dict[str, str]:
    symbols = {"AsyncSession": "session", "async_sessionmaker": "maker"}
    if not isinstance(module, ast.Module):
        return symbols

    for stmt in module.body:
        if isinstance(stmt, (ast.Import, ast.ImportFrom)):
            for alias in stmt.names:
                name = alias.asname or alias.name.split(".")[0]
                if isinstance(stmt, ast.ImportFrom) and not stmt.level and (stmt.module or "").split(".")[0] in {"sqlalchemy", "sqlmodel"}:
                    kind = {"AsyncSession": "session", "async_sessionmaker": "maker"}.get(alias.name)
                    symbols[name] = kind or "unknown"
                elif isinstance(stmt, ast.Import) and alias.name.split(".")[0] in {"sqlalchemy", "sqlmodel"}:
                    symbols[name] = "orm_module"
                else:
                    symbols[name] = "unknown"
        elif isinstance(stmt, (ast.Assign, ast.AnnAssign)):
            targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
            kind = "unknown"
            if isinstance(stmt, ast.AnnAssign) and stmt.value is None:
                continue
            if isinstance(stmt.value, ast.Call) and session_kind(stmt.value.func, symbols) == "maker":
                kind = "factory"
            elif isinstance(stmt.value, ast.Name):
                kind = symbols.get(stmt.value.id, "unknown")
            for target in targets:
                if isinstance(target, ast.Name):
                    symbols[target.id] = kind
        elif isinstance(stmt, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            symbols[stmt.name] = "unknown"
    return symbols


def session_kind(expr: ast.expr, symbols: dict[str, str]) -> str | None:
    name = qualified(expr, {})
    if "." not in name:
        return symbols.get(name)
    root, _, tail = name.partition(".")
    if symbols.get(root) == "orm_module":
        return {"AsyncSession": "session", "async_sessionmaker": "maker"}.get(tail.split(".")[-1])
    return None


def joined_task_names(value: ast.expr | None, aliases: dict[str, str]) -> set[str]:
    if not isinstance(value, ast.Await):
        return set()
    awaitable = value.value
    if isinstance(awaitable, ast.Name):
        return {awaitable.id}
    if isinstance(awaitable, ast.IfExp):
        return joined_task_names(ast.Await(awaitable.body), aliases) & joined_task_names(ast.Await(awaitable.orelse), aliases)
    if not isinstance(awaitable, ast.Call):
        return set()

    callee = qualified(awaitable.func, aliases)
    keywords = {kw.arg: kw.value for kw in awaitable.keywords}
    if None in keywords:
        return set()
    if callee == "asyncio.gather":
        arguments = []
        for arg in awaitable.args:
            if isinstance(arg, ast.Starred) and isinstance(arg.value, (ast.List, ast.Tuple)):
                arguments.extend(arg.value.elts)
            else:
                arguments.append(arg)
        returns = keywords.get("return_exceptions")
        if len(arguments) == 1 or isinstance(returns, ast.Constant) and returns.value is True:
            return {arg.id for arg in arguments if isinstance(arg, ast.Name)}
    if callee == "asyncio.wait_for":
        timeout = awaitable.args[1] if len(awaitable.args) == 2 else keywords.get("timeout")
        target = awaitable.args[0] if awaitable.args else keywords.get("fut")
        if isinstance(target, ast.Name) and isinstance(timeout, ast.Constant) and timeout.value is None:
            return {target.id}
    if callee == "asyncio.wait":
        tasks = awaitable.args[0] if len(awaitable.args) == 1 else keywords.get("fs")
        if len(awaitable.args) > 1 or awaitable.args and "fs" in keywords:
            return set()
        timeout = keywords.get("timeout")
        mode = keywords.get("return_when")
        if (isinstance(tasks, (ast.List, ast.Tuple, ast.Set))
                and (timeout is None or isinstance(timeout, ast.Constant) and timeout.value is None)
                and (mode is None or qualified(mode, aliases) == "asyncio.ALL_COMPLETED")):
            return {task.id for task in tasks.elts if isinstance(task, ast.Name)}
    return set()


def task_coroutine(call: ast.Call) -> ast.expr | None:
    if call.args:
        return None if isinstance(call.args[0], ast.Starred) else call.args[0]
    return next((kw.value for kw in call.keywords if kw.arg == "coro"), None)


def _shared_sessions(
    function: ast.AsyncFunctionDef, aliases: dict[str, str], symbols: dict[str, str],
    decisions: dict[ast.AST, bool], parents: dict[ast.AST, ast.AST],
    on_escape: Callable[[ast.Call, str, ast.AST, ast.AsyncWith], None] | None = None,
) -> Iterator[tuple[ast.AST, str, tuple[ast.AST, ast.AST, ast.AST]]]:
    # Each binding carries its allocation site, including through local aliases.
    bindings: dict[str, tuple[str, ast.AST]] = {}
    for arg in (*function.args.posonlyargs, *function.args.args, *function.args.kwonlyargs):
        annotation = arg.annotation
        if isinstance(annotation, ast.Constant) and isinstance(annotation.value, str):
            try:
                annotation = ast.parse(annotation.value, mode="eval").body
            except (SyntaxError, ValueError):
                annotation = None
        kind = session_kind(annotation, symbols) if annotation is not None else None
        bindings[arg.arg] = ("session" if kind == "session" else "unknown", arg)

    results: list[tuple[ast.AST, str, tuple[ast.AST, ast.AST, ast.AST]]] = []
    guards: dict[ast.If, bool] = {}
    groups: dict[str, ast.AsyncWith] = {}
    scope_items: dict[ast.AST, tuple[ast.AsyncWith, int]] = {}
    group_items: dict[ast.AsyncWith, dict[str, int]] = {}
    escapes: set[tuple[ast.Call, ast.AST]] = set()

    def joined(statements: list[ast.stmt], live: set[str]) -> bool | None:
        """Return True for a join, False for an unsafe exit, None for fallthrough."""
        for stmt in statements:
            value = stmt.value if isinstance(stmt, (ast.Expr, ast.Assign, ast.AnnAssign, ast.Return)) else None
            if live & joined_task_names(value, aliases):
                return True
            if isinstance(stmt, ast.AnnAssign) and stmt.value is None and isinstance(stmt.target, ast.Name):
                continue
            if isinstance(stmt, (ast.Try, getattr(ast, "TryStar", ast.Try))):
                try_stmt = cast(ast.Try, stmt)
                if try_stmt.finalbody:
                    writes = {
                        n.id
                        for block in [try_stmt.body, try_stmt.orelse, *(h.body for h in try_stmt.handlers)]
                        for inner in block
                        for n in ast.walk(inner)
                        if isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del))
                    }
                    writes.update(h.name for h in try_stmt.handlers if h.name)
                    if joined(try_stmt.finalbody, live - writes) is True:
                        return True
            if isinstance(stmt, ast.Assert) and isinstance(stmt.test, ast.Constant) and not stmt.test.value:
                return False
            if isinstance(stmt, ast.If):
                if isinstance(stmt.test, ast.Constant):
                    branch = stmt.body if stmt.test.value else stmt.orelse
                    outcome = joined(branch, live)
                    if outcome is not None:
                        return outcome
                    continue
                left, right = live.copy(), live.copy()
                branches = (joined(stmt.body, left), joined(stmt.orelse, right))
                continuing = [state for state, outcome in zip((left, right), branches) if outcome is None]
                if continuing:
                    live.clear()
                    live.update(set.intersection(*continuing))
                if False in branches:
                    return False
                if branches == (True, True):
                    return True
            elif isinstance(stmt, (ast.Return, ast.Raise, ast.Break, ast.Continue, ast.Try,
                                   ast.With, ast.AsyncWith, ast.For, ast.AsyncFor, ast.While)):
                return False
            else:
                source_is_task = isinstance(value, ast.Name) and value.id in live
                writes = {n.id for n in local_nodes(stmt) if isinstance(n, ast.Name)
                          and isinstance(n.ctx, (ast.Store, ast.Del))}
                live.difference_update(writes)
                if source_is_task and isinstance(stmt, (ast.Assign, ast.AnnAssign)):
                    targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
                    live.update(t.id for t in targets if isinstance(t, ast.Name))
                if not live:
                    return False
        return None

    def joined_before_exit(site: ast.Call, scope: ast.AsyncWith) -> bool:
        parent = parents.get(site)
        if (isinstance(parent, ast.Call) and qualified(parent.func, aliases) == "asyncio.gather"
                and site in parent.args and isinstance(parents.get(parent), ast.Await)
                and any(kw.arg == "return_exceptions" and isinstance(kw.value, ast.Constant)
                        and kw.value.value is True for kw in parent.keywords)):
            return True
        if isinstance(parent, ast.Await):
            return True
        # A single positional argument to an awaited gather completes before
        # gather can return or propagate that task's failure.
        if (isinstance(parent, ast.Call) and parent.args == [site]
                and not parent.keywords and qualified(parent.func, aliases) == "asyncio.gather"
                and isinstance(parents.get(parent), ast.Await)):
            return True
        if isinstance(parent, ast.Assign):
            targets = parent.targets
        elif isinstance(parent, ast.AnnAssign):
            targets = [parent.target]
        else:
            return False
        live = {target.id for target in targets if isinstance(target, ast.Name)}
        if not live:
            return False
        current: ast.AST = parent
        while current in parents:
            outer = parents[current]
            for _, statements in ast.iter_fields(outer):
                if isinstance(statements, list) and current in statements:
                    outcome = joined(statements[statements.index(current) + 1:], live)
                    if outcome is not None:
                        return outcome
            if outer is scope or not isinstance(outer, ast.If):
                return False
            current = outer
        return False

    history: dict[tuple[ast.AST, ast.AST], list[tuple[ast.AST, dict[ast.If, bool]]]] = {}
    handles: dict[str, ast.Call] = {}
    reported: set[tuple[ast.AST, ast.AST]] = set()

    captured: dict[ast.Call, list[tuple[str, ast.AST]]] = {}
    scheduled_origins: dict[ast.AST, ast.Call] = {}

    def session_arguments(call: ast.Call) -> list[tuple[str, ast.AST]]:
        args = [*call.args, *(kw.value for kw in call.keywords)]
        if isinstance(call.func, ast.Attribute):
            args.append(call.func.value)
        return [(arg.id, bindings[arg.id][1]) for arg in args if isinstance(arg, ast.Name)
                and arg.id in bindings and bindings[arg.id][0] == "session"]

    def bind(name: ast.expr, value: ast.expr | None) -> None:
        if isinstance(name, (ast.Tuple, ast.List)) and isinstance(value, (ast.Tuple, ast.List)):
            if len(name.elts) == len(value.elts) and all(isinstance(x, ast.Name) for x in name.elts):
                prior = bindings.copy()
                for target, source in zip(name.elts, value.elts):
                    bind(target, source)
                    if isinstance(source, ast.Name) and source.id in prior and isinstance(target, ast.Name):
                        bindings[target.id] = prior[source.id]
            return
        if isinstance(name, (ast.Tuple, ast.List)):
            for element in name.elts:
                bind(element, None)
            return
        if isinstance(name, ast.Starred):
            bind(name.value, None)
            return
        if not isinstance(name, ast.Name):
            return
        scheduler = qualified(value, aliases) if value is not None else ""
        alias_handle = handles.get(value.id) if isinstance(value, ast.Name) else None
        alias_group = groups.get(value.id) if isinstance(value, ast.Name) else None
        groups.pop(name.id, None)
        if alias_group is not None and isinstance(value, ast.Name):
            groups[name.id] = alias_group
            group_items[alias_group][name.id] = group_items[alias_group][value.id]
        handles.pop(name.id, None)
        if alias_handle is not None:
            handles[name.id] = alias_handle
        binding = bindings.get(value.id) if isinstance(value, ast.Name) else None
        if scheduler in {"asyncio.gather", "asyncio.create_task", "asyncio.loop.create_task"}:
            binding = (scheduler, name)
        if isinstance(value, ast.Call):
            callee = qualified(value.func, {})
            root = callee.split(".")[0]
            kind = bindings[root][0] if root in bindings else session_kind(value.func, symbols)
            if root in bindings and kind == "session":
                kind = "unknown"
            if kind in {"session", "factory", "maker"} and (root not in bindings or "." not in callee):
                binding = ("factory" if kind == "maker" else "session", name)
            if binding is None:
                arguments = session_arguments(value)
                if arguments:
                    captured[value] = arguments
                    binding = ("awaitable", value)
            if (isinstance(value.func, ast.Attribute) and isinstance(value.func.value, ast.Name)
                    and value.func.attr == "create_task" and value.func.value.id in groups):
                handles[name.id] = value
        if binding:
            bindings[name.id] = binding
        else:
            bindings[name.id] = ("unknown", name)

    def check_escape(site: ast.Call, group: ast.AsyncWith | None, group_name: str = "") -> None:
        coroutine = task_coroutine(site)
        if on_escape is None or coroutine is None:
            return
        if isinstance(coroutine, ast.Call):
            arguments = session_arguments(coroutine)
        elif isinstance(coroutine, ast.Name) and coroutine.id in bindings:
            kind, saved = bindings[coroutine.id]
            if kind != "awaitable" or not isinstance(saved, ast.Call):
                return
            arguments = captured[saved]
        else:
            return
        for name, origin in arguments:
            if origin not in scope_items or (site, origin) in escapes:
                continue
            scope, index = scope_items[origin]
            if group is scope and group_items[group][group_name] > index:
                continue
            ancestor = parents.get(group) if group is not None else None
            while ancestor is not None and ancestor is not scope:
                ancestor = parents.get(ancestor)
            if ancestor is scope or joined_before_exit(site, scope):
                continue
            escapes.add((site, origin))
            on_escape(site, name, origin, scope)

    def record(owner: ast.AST, site: ast.AST, coroutine: ast.expr) -> None:
        if isinstance(coroutine, ast.Name) and coroutine.id in bindings:
            kind, origin = bindings[coroutine.id]
            if kind != "awaitable" or not isinstance(origin, ast.Call):
                return
            arguments = captured[origin]
            if site is coroutine:
                site = origin
            scheduled_origins[site] = origin
        elif isinstance(coroutine, ast.Call):
            arguments = session_arguments(coroutine)
        else:
            return
        for name, origin in arguments:
            key = (owner, origin)
            if key in reported:
                continue
            prior = history.setdefault(key, [])
            for other, conditions in prior:
                if (scheduled_origins.get(other, other) is not scheduled_origins.get(site, site)
                        and all(guards.get(k, v) == v for k, v in conditions.items())):
                    results.append((owner, name, (origin, other, site)))
                    reported.add(key)
                    break
            if not prior or prior[-1][0] is not site:
                history[key] = [*prior, (site, guards.copy())]

    def retire(sites: set[ast.AST]) -> None:
        if not sites:
            return
        for key, pending in history.items():
            history[key] = [entry for entry in pending if entry[0] not in sites]

    def walk_block(statements: list[ast.stmt]) -> bool:
        """Return whether control can reach the end of this statement list."""
        return all(walk(stmt) for stmt in statements)

    def merge_history(other: dict[tuple[ast.AST, ast.AST], list[tuple[ast.AST, dict[ast.If, bool]]]]) -> None:
        for key, entries in other.items():
            pending = history.setdefault(key, [])
            history[key] = entries + [entry for entry in pending if entry not in entries]

    def walk(node: ast.AST) -> bool:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
            return True
        if isinstance(node, ast.If):
            walk(node.test)
            if isinstance(node.test, ast.Constant):
                return walk_block(node.body if node.test.value else node.orelse)
            if node in decisions:
                return walk_block(node.body if decisions[node] else node.orelse)
            before = bindings.copy()
            before_groups = groups.copy()
            before_handles = handles.copy()
            before_history = history.copy()
            guards[node] = True
            left_reachable = walk_block(node.body)
            left_history = history.copy()
            left_handles = handles.copy()
            handles.clear()
            handles.update(before_handles)
            history.clear()
            history.update(before_history)
            left = bindings.copy()
            left_groups = groups.copy()
            groups.clear()
            groups.update(before_groups)
            bindings.clear()
            bindings.update(before)
            guards[node] = False
            right_reachable = walk_block(node.orelse)
            del guards[node]
            if not left_reachable:
                return right_reachable
            if not right_reachable:
                bindings.clear()
                bindings.update(left)
                groups.clear()
                groups.update(left_groups)
                handles.clear()
                handles.update(left_handles)
                history.clear()
                history.update(left_history)
                return True
            merge_history(left_history)
            for name in list(handles):
                if handles[name] is not left_handles.get(name):
                    del handles[name]
            for name in list(bindings):
                if bindings[name] != left.get(name):
                    bindings[name] = ("unknown", node)
            for name in left.keys() - bindings.keys():
                bindings[name] = ("unknown", node)
            for name in list(groups):
                if groups[name] != left_groups.get(name):
                    del groups[name]
            return True
        if isinstance(node, ast.While) and isinstance(node.test, ast.Constant) and not node.test.value:
            return walk_block(node.orelse)
        if isinstance(node, ast.For) and isinstance(node.iter, (ast.List, ast.Tuple, ast.Set)) and not node.iter.elts:
            return walk_block(node.orelse)
        if isinstance(node, (ast.For, ast.AsyncFor, ast.While)) and decisions.get(node) is False:
            return walk_block(node.orelse)
        if isinstance(node, ast.AsyncWith):
            previous_scopes = scope_items.copy()
            group_items[node] = {}
            for index, item in enumerate(node.items):
                walk(item.context_expr)
                if item.optional_vars is not None:
                    bind(item.optional_vars, item.context_expr)
                    expr = item.context_expr
                    if (isinstance(item.optional_vars, ast.Name) and isinstance(expr, ast.Call)
                            and isinstance(expr.func, ast.Attribute) and expr.func.attr == "begin"
                            and isinstance(expr.func.value, ast.Name)):
                        factory = expr.func.value.id
                        kind = bindings[factory][0] if factory in bindings else symbols.get(factory)
                        if kind == "factory":
                            bindings[item.optional_vars.id] = ("session", item.optional_vars)
                    if isinstance(item.optional_vars, ast.Name):
                        binding = bindings.get(item.optional_vars.id)
                        if binding is not None and binding[0] == "session":
                            scope_items[binding[1]] = (node, index)
                if (isinstance(item.optional_vars, ast.Name) and isinstance(item.context_expr, ast.Call)
                        and qualified(item.context_expr.func, aliases) == "asyncio.TaskGroup"):
                    groups[item.optional_vars.id] = node
                    group_items[node][item.optional_vars.id] = index
            falls_through = walk_block(node.body)
            scope_items.clear()
            scope_items.update(previous_scopes)
            for name in [name for name, group in groups.items() if group is node]:
                del groups[name]
            # A context manager can suppress a raise. Return and loop control
            # propagate, but an arbitrary async manager may allow fallthrough.
            return falls_through or any(isinstance(stmt, ast.Raise) for stmt in local_nodes(node))
        if isinstance(node, ast.With):
            for item in node.items:
                walk(item.context_expr)
                if item.optional_vars:
                    bind(item.optional_vars, None)
            falls_through = walk_block(node.body)
            return falls_through or any(isinstance(stmt, ast.Raise) for stmt in local_nodes(node))
        if isinstance(node, ast.Call):
            callee = qualified(node.func, aliases)
            if isinstance(node.func, ast.Name) and node.func.id in bindings:
                callee = bindings[node.func.id][0]
            if callee in {"asyncio.create_task", "asyncio.loop.create_task"}:
                check_escape(node, None)
            if callee == "asyncio.gather":
                for coroutine in node.args:
                    if isinstance(coroutine, ast.Starred) and isinstance(coroutine.value, (ast.List, ast.Tuple)):
                        for task_expr in coroutine.value.elts:
                            record(node, task_expr, task_expr)
                    else:
                        record(node, coroutine, coroutine)
            elif (isinstance(node.func, ast.Attribute) and node.func.attr == "create_task"
                  and isinstance(node.func.value, ast.Name) and node.func.value.id in groups):
                group_name = node.func.value.id
                scheduled = task_coroutine(node)
                if scheduled is not None:
                    record(groups[group_name], node, scheduled)
                check_escape(node, groups[group_name], group_name)
        if hasattr(ast, "Match") and isinstance(node, ast.Match) or isinstance(node, ast.Try) or (
            hasattr(ast, "TryStar") and isinstance(node, ast.TryStar)
        ):
            def snapshot_state() -> tuple[
                dict[str, tuple[str, ast.AST]],
                dict[str, ast.AsyncWith],
                dict[str, ast.Call],
                dict[tuple[ast.AST, ast.AST], list[tuple[ast.AST, dict[ast.If, bool]]]],
            ]:
                return bindings.copy(), groups.copy(), handles.copy(), history.copy()

            def restore_state(
                snap: tuple[
                    dict[str, tuple[str, ast.AST]],
                    dict[str, ast.AsyncWith],
                    dict[str, ast.Call],
                    dict[tuple[ast.AST, ast.AST], list[tuple[ast.AST, dict[ast.If, bool]]]],
                ],
            ) -> None:
                b_snap, g_snap, h_snap, hist_snap = snap
                bindings.clear()
                bindings.update(b_snap)
                groups.clear()
                groups.update(g_snap)
                handles.clear()
                handles.update(h_snap)
                history.clear()
                history.update(hist_snap)

            def join_branches(
                branches: list[
                    tuple[
                        dict[str, tuple[str, ast.AST]],
                        dict[str, ast.AsyncWith],
                        dict[str, ast.Call],
                        dict[tuple[ast.AST, ast.AST], list[tuple[ast.AST, dict[ast.If, bool]]]],
                    ]
                ],
            ) -> None:
                restore_state(branches[0])
                for other_b, other_g, other_h, other_hist in branches[1:]:
                    for name in [n for n in list(groups) if groups[n] is not other_g.get(n)]:
                        del groups[name]
                    for name in [n for n in list(handles) if handles[n] is not other_h.get(n)]:
                        del handles[name]
                    for name in list(bindings):
                        if bindings[name] != other_b.get(name):
                            bindings[name] = ("unknown", node)
                    for name in other_b.keys() - bindings.keys():
                        bindings[name] = ("unknown", node)
                    merge_history(other_hist)

            initial_snap = snapshot_state()
            if hasattr(ast, "Match") and isinstance(node, ast.Match):
                walk(node.subject)
                initial_snap = snapshot_state()
                case_states = []
                for case in node.cases:
                    restore_state(initial_snap)
                    for pat in ast.walk(case.pattern):
                        capture = getattr(pat, "name", None) or getattr(pat, "rest", None)
                        if isinstance(capture, str):
                            bindings.pop(capture, None)
                            handles.pop(capture, None)
                            groups.pop(capture, None)
                    if case.guard:
                        walk(case.guard)
                    if walk_block(case.body):
                        case_states.append(snapshot_state())
                last_case = node.cases[-1] if node.cases else None
                exhaustive = (
                    last_case is not None
                    and last_case.guard is None
                    and isinstance(last_case.pattern, ast.MatchAs)
                    and last_case.pattern.pattern is None
                )
                if not exhaustive:
                    case_states.append(initial_snap)
                if not case_states:
                    return False
                join_branches(case_states)
                return True

            assert isinstance(node, ast.Try) or (hasattr(ast, "TryStar") and isinstance(node, ast.TryStar))
            try_falls_through = walk_block(node.body)
            post_try_snap = snapshot_state()
            branch_states = []
            if try_falls_through and walk_block(node.orelse):
                branch_states.append(snapshot_state())
            for handler in node.handlers:
                restore_state(initial_snap)
                if handler.name:
                    bindings.pop(handler.name, None)
                    handles.pop(handler.name, None)
                    groups.pop(handler.name, None)
                if handler.type is not None:
                    walk(handler.type)
                if walk_block(handler.body):
                    branch_states.append(snapshot_state())
            if not branch_states:
                restore_state(post_try_snap)
                if node.finalbody:
                    walk_block(node.finalbody)
                return False
            join_branches(branch_states)
            if node.finalbody:
                return walk_block(node.finalbody)
            return True
        loop_history = history.copy() if isinstance(node, (ast.For, ast.AsyncFor, ast.While)) else None
        for field, value in ast.iter_fields(node):
            if field == "body" and isinstance(node, (ast.For, ast.AsyncFor)):
                bind(node.target, None)
            if field in {"body", "orelse", "finalbody"} and isinstance(value, list):
                walk_block(value)
            elif isinstance(value, ast.AST):
                walk(value)
            elif isinstance(value, list):
                for child in value:
                    if isinstance(child, ast.AST):
                        walk(child)
        if loop_history is not None:
            # A loop body may execute zero times. Its awaits cannot prove that
            # an incoming task completed on every path.
            merge_history(loop_history)
        if isinstance(node, ast.Await):
            completed: set[ast.AST] = {handles[name] for name in joined_task_names(node, aliases) if name in handles}
            if isinstance(node.value, ast.Call):
                completed.add(node.value)
            retire(completed)
        if isinstance(node, ast.AugAssign):
            bind(node.target, None)
        if isinstance(node, ast.Delete):
            for target in node.targets:
                bind(target, None)
        if isinstance(node, ast.Assign):
            for target in node.targets:
                bind(target, node.value)
        elif isinstance(node, (ast.NamedExpr, ast.AnnAssign)) and node.value is not None:
            bind(node.target, node.value)

        return not isinstance(node, (ast.Return, ast.Raise, ast.Break, ast.Continue))

    walk_block(function.body)
    yield from results


MAX_SESSION_PATHS = 16


def shared_sessions(
    function: ast.AsyncFunctionDef, aliases: dict[str, str], symbols: dict[str, str],
    on_escape: Callable[[ast.Call, str, ast.AST, ast.AsyncWith], None] | None = None,
) -> Iterator[tuple[ast.AST, str, tuple[ast.AST, ast.AST, ast.AST]]]:
    nodes = list(local_nodes(function))
    if not any(isinstance(n, (ast.Name, ast.Attribute, ast.Call, ast.Subscript)) and qualified(n, aliases).rsplit(".", 1)[-1]
               in {"create_task", "gather"} for n in nodes):
        return
    used_names = {n.id for item in nodes if isinstance(item, ast.Call)
                  for n in ast.walk(item) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)}
    sources: dict[str, set[str]] = {}
    for item in nodes:
        if isinstance(item, (ast.Assign, ast.AnnAssign, ast.NamedExpr)) and item.value is not None:
            targets = item.targets if isinstance(item, ast.Assign) else [item.target]
            reads = {n.id for n in ast.walk(item.value) if isinstance(n, ast.Name)}
            for target in targets:
                for bound in ast.walk(target):
                    if isinstance(bound, ast.Name):
                        sources.setdefault(bound.id, set()).update(reads)
    pending = list(used_names)
    while pending:
        additional = sources.get(pending.pop(), set()) - used_names
        used_names.update(additional)
        pending.extend(additional)
    decisions: list[ast.AST] = []
    for node in nodes:
        if isinstance(node, (ast.For, ast.AsyncFor)):
            if (isinstance(node, ast.For) and isinstance(node.iter, (ast.List, ast.Tuple, ast.Set))
                    and not any(isinstance(elt, ast.Starred) for elt in node.iter.elts)):
                continue
            decisions.append(node)
        elif (isinstance(node, (ast.If, ast.While)) and not isinstance(node.test, ast.Constant)
              and any(isinstance(n, ast.Name) and n.id in used_names and isinstance(n.ctx, (ast.Store, ast.Del))
                      for n in local_nodes(node))):
            decisions.append(node)

    seen: set[tuple[ast.AST, ast.AST]] = set()
    escapes: set[tuple[ast.Call, ast.AST]] = set()

    def emit(site: ast.Call, name: str, origin: ast.AST, scope: ast.AsyncWith) -> None:
        if on_escape and (site, origin) not in escapes:
            escapes.add((site, origin))
            on_escape(site, name, origin, scope)

    parents = {child: parent for parent in nodes for child in ast.iter_child_nodes(parent)}
    parents.update((child, function) for child in ast.iter_child_nodes(function))
    parameters = {arg.arg for arg in [*function.args.posonlyargs, *function.args.args, *function.args.kwonlyargs]
                  if isinstance(arg.annotation, ast.Name) and arg.annotation.id == "bool"}
    parameters.difference_update(n.id for n in nodes if isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Del, ast.Store)))
    predicates: dict[str, ast.AST] = {}
    equivalent: dict[ast.AST, tuple[ast.AST, bool]] = {}
    independent = []
    for decision in decisions:
        if isinstance(decision, ast.If):
            test = decision.test
            inverted = isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not)
            operand = test.operand if isinstance(test, ast.UnaryOp) and inverted else test
            if isinstance(operand, ast.Name) and operand.id in parameters:
                first = predicates.setdefault(operand.id, decision)
                if isinstance(first, ast.If) and first is not decision:
                    equivalent[decision] = (first, inverted != isinstance(first.test, ast.UnaryOp))
                    continue
        independent.append(decision)
    explicit = independent[:MAX_SESSION_PATHS.bit_length() - 1]
    for mask in range(1 << len(explicit)):
        path = {n: bool(mask & (1 << index)) for index, n in enumerate(explicit)}
        if not mask:
            # Preserve the incoming identities even beyond the enumeration budget.
            path.update(dict.fromkeys(independent[len(explicit):], False))
        for decision, (first, inverted) in equivalent.items():
            if first in path:
                path[decision] = path[first] != inverted
        for site, name, evidence in _shared_sessions(function, aliases, symbols, path, parents, emit if on_escape else None):
            key = (site, evidence[0])
            if key not in seen:
                seen.add(key)
                yield site, name, evidence


def async_lock_contexts(root: ast.AST) -> Iterator[tuple[ast.AsyncWith, list[str]]]:
    for statement in local_nodes(root):
        if isinstance(statement, ast.AsyncWith):
            locks = [
                qualified(item.context_expr, {}) for item in statement.items
                if isinstance(item.context_expr, (ast.Name, ast.Attribute))
            ]
            yield statement, locks


def is_async_lock_name(name: str) -> bool:
    return "lock" in name.lower() and not any(
        marker in name.lower() for marker in ("rlock", "reentrant")
    )


def _exception_expression(expr: ast.expr, names: set[str]) -> bool:
    """Apply expression bindings and report whether its value is the caught object."""
    if isinstance(expr, ast.Name):
        return expr.id in names
    if isinstance(expr, ast.NamedExpr) and isinstance(expr.target, ast.Name):
        original = _exception_expression(expr.value, names)
        if original:
            names.add(expr.target.id)
        else:
            names.discard(expr.target.id)
        return original
    if isinstance(expr, (ast.ListComp, ast.DictComp, ast.SetComp, ast.GeneratorExp)):
        _exception_expression(expr.generators[0].iter, names)
        if not isinstance(expr, ast.GeneratorExp):
            for child in ast.walk(expr):
                if isinstance(child, ast.NamedExpr) and isinstance(child.target, ast.Name):
                    names.discard(child.target.id)
        return False
    if isinstance(expr, ast.BoolOp):
        original = _exception_expression(expr.values[0], names)
        possible = names.copy()
        for part in expr.values[1:]:
            value_original = _exception_expression(part, names)
            possible.intersection_update(names)
            original = original and value_original
        names.intersection_update(possible)
        return original
    if isinstance(expr, ast.IfExp):
        _exception_expression(expr.test, names)
        if isinstance(expr.test, ast.Constant):
            return _exception_expression(expr.body if expr.test.value else expr.orelse, names)
        left, right = names.copy(), names.copy()
        original_left = _exception_expression(expr.body, left)
        original_right = _exception_expression(expr.orelse, right)
        names.clear()
        names.update(left & right)
        return original_left and original_right
    if isinstance(expr, ast.Lambda):
        for default in [*expr.args.defaults, *expr.args.kw_defaults]:
            if default is not None:
                _exception_expression(default, names)
        return False
    for child in ast.iter_child_nodes(expr):
        if isinstance(child, ast.expr):
            _exception_expression(child, names)
        elif isinstance(child, ast.keyword):
            _exception_expression(child.value, names)
    return False


def handler_reraises(body: list[ast.stmt], exception_name: str | None) -> bool:
    def outcomes(statements: list[ast.stmt], names: set[str], original_active: bool = True) -> set[str]:
        paths = {"next"}
        for stmt in statements:
            if "next" not in paths:
                break
            paths.remove("next")
            if isinstance(stmt, ast.Raise):
                same = original_active if stmt.exc is None else _exception_expression(stmt.exc, names)
                paths.add("raise" if same else "replacement")
            elif isinstance(stmt, (ast.Assign, ast.AnnAssign, ast.AugAssign, ast.Delete)):
                if isinstance(stmt, ast.AnnAssign) and stmt.value is None:
                    paths.add("next")
                    continue
                targets = (stmt.targets if isinstance(stmt, (ast.Assign, ast.Delete)) else [stmt.target])
                value = stmt.value if isinstance(stmt, (ast.Assign, ast.AnnAssign)) else None
                original = value is not None and _exception_expression(value, names)
                for target in targets:
                    if isinstance(target, ast.Name):
                        names.discard(target.id)
                        if original:
                            names.add(target.id)
                    elif isinstance(target, (ast.List, ast.Tuple)):
                        names.difference_update(n.id for n in ast.walk(target)
                                                if isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del)))
                paths.add("next")
            elif isinstance(stmt, ast.Assert):
                _exception_expression(stmt.test, names)
                paths.add("next")
                if isinstance(stmt.test, ast.Constant) and not stmt.test.value:
                    paths.add("replacement")
            elif isinstance(stmt, (ast.Import, ast.ImportFrom)):
                for alias in stmt.names:
                    names.discard(alias.asname or alias.name.partition(".")[0])
                paths.add("next")
            elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                names.discard(stmt.name)
                paths.add("next")
            elif isinstance(stmt, ast.Expr):
                _exception_expression(stmt.value, names)
                paths.add("next")
            elif isinstance(stmt, (ast.Return, ast.Break, ast.Continue)):
                paths.add("break" if isinstance(stmt, ast.Break) else "continue" if isinstance(stmt, ast.Continue) else "stop")
            elif hasattr(ast, "Match") and isinstance(stmt, ast.Match):
                _exception_expression(stmt.subject, names)
                continuing = []
                for case in stmt.cases:
                    case_names = names.copy()
                    for pattern in ast.walk(case.pattern):
                        capture = getattr(pattern, "name", None) or getattr(pattern, "rest", None)
                        if isinstance(capture, str):
                            case_names.discard(capture)
                    if case.guard:
                        _exception_expression(case.guard, case_names)
                    case_paths = outcomes(case.body, case_names, original_active)
                    paths.update(case_paths)
                    if "next" in case_paths:
                        continuing.append(case_names)
                last = stmt.cases[-1]
                if last.guard is not None or not isinstance(last.pattern, ast.MatchAs) or last.pattern.pattern is not None:
                    paths.add("next")
                    continuing.append(names.copy())
                if continuing:
                    names.clear()
                    names.update(set.intersection(*continuing))
            elif isinstance(stmt, (ast.For, ast.AsyncFor)):
                _exception_expression(stmt.iter, names)
                loop_names = names.copy()
                loop_names.difference_update(n.id for n in ast.walk(stmt.target)
                                             if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store))
                loop_paths = outcomes(stmt.body, loop_names, original_active)
                paths.update(loop_paths - {"next", "break", "continue"})
                if "break" in loop_paths:
                    paths.add("next")
                names.intersection_update(loop_names)
                other_names = names.copy()
                paths.update(outcomes(stmt.orelse, other_names, original_active))
                if "break" in loop_paths:
                    names.intersection_update(other_names)
                else:
                    names.clear()
                    names.update(other_names)
            elif isinstance(stmt, ast.While) and isinstance(stmt.test, ast.Constant) and not stmt.test.value:
                paths.update(outcomes(stmt.orelse, names, original_active))
            elif isinstance(stmt, ast.Try) or hasattr(ast, "TryStar") and isinstance(stmt, ast.TryStar):
                success_names = names.copy()
                attempted = outcomes(stmt.body, success_names, original_active)
                continuing = []
                if "next" in attempted:
                    attempted.remove("next")
                    success = outcomes(stmt.orelse, success_names, original_active)
                    attempted.update(success)
                    if "next" in success:
                        continuing.append(success_names)
                if "replacement" in attempted and stmt.handlers and not stmt.orelse:
                    raised = stmt.body[0] if len(stmt.body) == 1 else None
                    raised_type = (raised.exc.func if isinstance(raised, ast.Raise)
                                   and isinstance(raised.exc, ast.Call) else None)
                    if any(handler.type is None or qualified(handler.type, {}) == "builtins.BaseException"
                           or isinstance(raised_type, ast.Name) and isinstance(handler.type, ast.Name)
                           and handler.type.id == raised_type.id for handler in stmt.handlers):
                        attempted.discard("replacement")
                for handler in stmt.handlers:
                    handler_names = names & success_names
                    if handler.name:
                        handler_names.discard(handler.name)
                    handled = outcomes(handler.body, handler_names, False)
                    if handler.name:
                        handler_names.discard(handler.name)
                    attempted.update(handled)
                    if "next" in handled:
                        continuing.append(handler_names)
                if continuing:
                    names.clear()
                    names.update(set.intersection(*continuing))
                else:
                    # A finally suite still runs after a return or an explicit raise.
                    names.intersection_update(success_names)
                cleanup = outcomes(stmt.finalbody, names, original_active and "replacement" not in attempted)
                paths.update(cleanup - {"next"})
                if "next" in cleanup:
                    paths.update(attempted)
            elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                for item in stmt.items:
                    _exception_expression(item.context_expr, names)
                    if item.optional_vars:
                        names.difference_update(n.id for n in ast.walk(item.optional_vars)
                                                if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store))
                nested = outcomes(stmt.body, names, original_active)
                paths.update(nested)
                if nested & {"raise", "replacement", "stop"}:
                    paths.add("next")
            elif isinstance(stmt, ast.If):
                _exception_expression(stmt.test, names)
                branches = ([stmt.body if stmt.test.value else stmt.orelse]
                            if isinstance(stmt.test, ast.Constant) else [stmt.body, stmt.orelse])
                continuing = []
                for branch in branches:
                    branch_names = names.copy()
                    branch_paths = outcomes(branch, branch_names, original_active)
                    paths.update(branch_paths)
                    if "next" in branch_paths:
                        continuing.append(branch_names)
                if continuing:
                    names.clear()
                    names.update(set.intersection(*continuing))
            else:
                paths.add("next")
                if isinstance(stmt, (ast.For, ast.AsyncFor, ast.While, ast.With, ast.AsyncWith)):
                    paths.update(outcomes(stmt.body, names.copy(), original_active) - {"next"})
        return paths

    return outcomes(body, {exception_name} if exception_name else set()) == {"raise"}


def swallowed_cancellation(
    function: ast.AsyncFunctionDef, aliases: dict[str, str],
) -> Iterator[ast.ExceptHandler]:
    for node in local_nodes(function):
        if not isinstance(node, (ast.Try, getattr(ast, "TryStar", ast.Try))):
            continue
        for handler in getattr(node, "handlers", ()):
            catch_types = handler.type.elts if isinstance(handler.type, ast.Tuple) else [handler.type]
            names = {qualified(item, aliases) for item in catch_types if item is not None}
            broad = handler.type is None or bool(names & {"BaseException", "builtins.BaseException"})
            if broad or names & {"asyncio.CancelledError", "asyncio.exceptions.CancelledError", "CancelledError"}:
                if not handler_reraises(handler.body, handler.name):
                    yield handler
                break
