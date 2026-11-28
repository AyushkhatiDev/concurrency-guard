"""Static checks for structured concurrency."""
from __future__ import annotations

import ast
from collections.abc import Callable, Iterator


def local_nodes(root: ast.AST) -> Iterator[ast.AST]:
    for child in ast.iter_child_nodes(root):
        if not isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            yield child
            yield from local_nodes(child)


def asyncio_names(module: ast.AST) -> dict[str, str]:
    names = {"asyncio": "asyncio"}
    if isinstance(module, ast.Module):
        for stmt in module.body:
            if isinstance(stmt, ast.Import):
                for alias in stmt.names:
                    if alias.name == "asyncio":
                        names[alias.asname or alias.name] = "asyncio"
            elif isinstance(stmt, ast.ImportFrom) and stmt.module == "asyncio" and stmt.level == 0:
                for alias in stmt.names:
                    names[alias.asname or alias.name] = f"asyncio.{alias.name}"
    return names


def qualified(expr: ast.AST, aliases: dict[str, str]) -> str:
    if isinstance(expr, ast.Name):
        return aliases.get(expr.id, expr.id)
    if isinstance(expr, ast.Attribute):
        return f"{qualified(expr.value, aliases)}.{expr.attr}"
    return ""


def session_symbols(module: ast.AST | None) -> dict[str, str]:
    symbols = {"AsyncSession": "session", "async_sessionmaker": "maker"}
    if isinstance(module, ast.Module):
        for stmt in module.body:
            if isinstance(stmt, ast.ImportFrom) and (stmt.module or "").split(".")[0] in {"sqlalchemy", "sqlmodel"}:
                for alias in stmt.names:
                    if alias.name in symbols:
                        symbols[alias.asname or alias.name] = symbols[alias.name]
            if (isinstance(stmt, ast.Assign) and isinstance(stmt.value, ast.Call)
                    and symbols.get(qualified(stmt.value.func, {}).split(".")[-1]) == "maker"):
                for target in stmt.targets:
                    if isinstance(target, ast.Name):
                        symbols[target.id] = "factory"
    return symbols


def shared_sessions(
    function: ast.AsyncFunctionDef, aliases: dict[str, str], symbols: dict[str, str],
    on_escape: Callable[[ast.Call, str, ast.AST, ast.AsyncWith], None] | None = None,
) -> Iterator[tuple[ast.AST, str, tuple[ast.AST, ast.AST, ast.AST]]]:
    # Each binding carries its allocation site, including through local aliases.
    bindings: dict[str, tuple[str, ast.AST]] = {}
    for arg in (*function.args.posonlyargs, *function.args.args, *function.args.kwonlyargs):
        annotation = ast.unparse(arg.annotation).strip("'\u0022") if arg.annotation else "Any"
        if (symbols.get(annotation.split(".")[-1]) == "session" or
                annotation in {"Any", "typing.Any"} and arg.arg in {"db", "session", "async_session"}):
            bindings[arg.arg] = ("session", arg)

    results: list[tuple[ast.AST, str, tuple[ast.AST, ast.AST, ast.AST]]] = []
    guards: dict[ast.If, bool] = {}
    groups: dict[str, ast.AsyncWith] = {}
    scope_items: dict[ast.AST, tuple[ast.AsyncWith, int]] = {}
    group_items: dict[ast.AsyncWith, dict[str, int]] = {}
    parents = {child: node for node in ast.walk(function) for child in ast.iter_child_nodes(node)}
    escapes: set[tuple[ast.Call, ast.AST]] = set()

    def joined(statements: list[ast.stmt], handle: str) -> bool | None:
        """Return True for a join, False for an unsafe exit, None for fallthrough."""
        for stmt in statements:
            value = stmt.value if isinstance(stmt, (ast.Expr, ast.Assign, ast.AnnAssign, ast.Return)) else None
            if (isinstance(value, ast.Await) and isinstance(value.value, ast.Name)
                    and value.value.id == handle):
                return True
            if isinstance(stmt, ast.If):
                if isinstance(stmt.test, ast.Constant):
                    branch = stmt.body if stmt.test.value else stmt.orelse
                    outcome = joined(branch, handle)
                    if outcome is not None:
                        return outcome
                    continue
                branches = (joined(stmt.body, handle), joined(stmt.orelse, handle))
                if False in branches:
                    return False
                if branches == (True, True):
                    return True
            elif isinstance(stmt, (ast.Return, ast.Raise, ast.Break, ast.Continue, ast.Try,
                                   ast.With, ast.AsyncWith, ast.For, ast.AsyncFor, ast.While)) or any(isinstance(n, ast.Name) and n.id == handle
                     and isinstance(n.ctx, (ast.Store, ast.Del)) for n in local_nodes(stmt)):
                return False
        return None

    def joined_before_exit(site: ast.Call, scope: ast.AsyncWith) -> bool:
        parent = parents.get(site)
        if isinstance(parent, ast.Await):
            return True
        if isinstance(parent, ast.Assign) and len(parent.targets) == 1:
            target = parent.targets[0]
        elif isinstance(parent, ast.AnnAssign):
            target = parent.target
        else:
            return False
        if not isinstance(target, ast.Name):
            return False
        current: ast.AST = parent
        while current in parents:
            outer = parents[current]
            for _, statements in ast.iter_fields(outer):
                if isinstance(statements, list) and current in statements:
                    outcome = joined(statements[statements.index(current) + 1:], target.id)
                    if outcome is not None:
                        return outcome
            if outer is scope or not isinstance(outer, ast.If):
                return False
            current = outer
        return False

    history: dict[tuple[ast.AST, ast.AST], list[tuple[ast.AST, dict[ast.If, bool]]]] = {}
    reported: set[tuple[ast.AST, ast.AST]] = set()

    def bind(name: ast.expr, value: ast.expr | None) -> None:
        if not isinstance(name, ast.Name):
            return
        groups.pop(name.id, None)
        binding = bindings.get(value.id) if isinstance(value, ast.Name) else None
        if isinstance(value, ast.Call):
            callee = qualified(value.func, {}).split(".")[-1]
            kind = bindings[callee][0] if callee in bindings else symbols.get(callee)
            if kind in {"session", "factory", "maker"}:
                binding = ("factory" if kind == "maker" else "session", name)
        if binding:
            bindings[name.id] = binding
        else:
            bindings.pop(name.id, None)

    def check_escape(site: ast.Call, group: ast.AsyncWith | None, group_name: str = "") -> None:
        if on_escape is None or not site.args or not isinstance(site.args[0], ast.Call):
            return
        coroutine = site.args[0]
        for arg in (*coroutine.args, *(kw.value for kw in coroutine.keywords)):
            if not isinstance(arg, ast.Name) or arg.id not in bindings:
                continue
            kind, origin = bindings[arg.id]
            if kind != "session" or origin not in scope_items or (site, origin) in escapes:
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
            on_escape(site, arg.id, origin, scope)

    def record(owner: ast.AST, site: ast.AST, coroutine: ast.expr) -> None:
        if not isinstance(coroutine, ast.Call):
            return
        args = [*coroutine.args, *(kw.value for kw in coroutine.keywords)]
        if isinstance(coroutine.func, ast.Attribute):
            args.append(coroutine.func.value)
        for arg in args:
            if not isinstance(arg, ast.Name) or arg.id not in bindings:
                continue
            kind, origin = bindings[arg.id]
            key = (owner, origin)
            if kind != "session" or key in reported:
                continue
            prior = history.setdefault(key, [])
            for other, conditions in prior:
                if other is not site and all(guards.get(k, v) == v for k, v in conditions.items()):
                    results.append((owner, arg.id, (origin, other, site)))
                    reported.add(key)
                    break
            if not prior or prior[-1][0] is not site:
                prior.append((site, guards.copy()))

    def walk(node: ast.AST) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
            return
        if isinstance(node, ast.If):
            walk(node.test)
            if isinstance(node.test, ast.Constant):
                for stmt in node.body if node.test.value else node.orelse:
                    walk(stmt)
                return
            before = bindings.copy()
            before_groups = groups.copy()
            guards[node] = True
            for stmt in node.body:
                walk(stmt)
            left = bindings.copy()
            left_groups = groups.copy()
            groups.clear()
            groups.update(before_groups)
            bindings.clear()
            bindings.update(before)
            guards[node] = False
            for stmt in node.orelse:
                walk(stmt)
            del guards[node]
            for name in list(bindings):
                if bindings[name] != left.get(name):
                    del bindings[name]
            for name in list(groups):
                if groups[name] != left_groups.get(name):
                    del groups[name]
            return
        if isinstance(node, ast.AsyncWith):
            previous_scopes = scope_items.copy()
            group_items[node] = {}
            for index, item in enumerate(node.items):
                walk(item.context_expr)
                if item.optional_vars is not None:
                    bind(item.optional_vars, item.context_expr)
                    if isinstance(item.optional_vars, ast.Name):
                        binding = bindings.get(item.optional_vars.id)
                        if binding is not None and binding[0] == "session":
                            scope_items[binding[1]] = (node, index)
                if (isinstance(item.optional_vars, ast.Name) and isinstance(item.context_expr, ast.Call)
                        and qualified(item.context_expr.func, aliases) == "asyncio.TaskGroup"):
                    groups[item.optional_vars.id] = node
                    group_items[node][item.optional_vars.id] = index
            for stmt in node.body:
                walk(stmt)
            scope_items.clear()
            scope_items.update(previous_scopes)
            for name in [name for name, group in groups.items() if group is node]:
                del groups[name]
            return
        if isinstance(node, ast.Call):
            if qualified(node.func, aliases) == "asyncio.create_task":
                check_escape(node, None)
            if qualified(node.func, aliases) == "asyncio.gather":
                for coroutine in node.args:
                    record(node, coroutine, coroutine)
            elif (isinstance(node.func, ast.Attribute) and node.func.attr == "create_task"
                  and isinstance(node.func.value, ast.Name) and node.func.value.id in groups and node.args):
                group_name = node.func.value.id
                record(groups[group_name], node, node.args[0])
                check_escape(node, groups[group_name], group_name)
        for child in ast.iter_child_nodes(node):
            walk(child)
        if isinstance(node, ast.Assign):
            for target in node.targets:
                bind(target, node.value)
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            bind(node.target, node.value)

    for stmt in function.body:
        walk(stmt)
    yield from results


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


def handler_reraises(body: list[ast.stmt], exception_name: str | None) -> bool:
    def outcomes(statements: list[ast.stmt], original_active: bool = True) -> set[str]:
        paths = {"next"}
        for stmt in statements:
            if "next" not in paths:
                break
            paths.remove("next")
            if isinstance(stmt, ast.Raise):
                same = (stmt.exc is None and original_active) or isinstance(stmt.exc, ast.Name) and stmt.exc.id == exception_name
                paths.add("raise" if same else "stop")
            elif isinstance(stmt, (ast.Return, ast.Break, ast.Continue)):
                paths.add("stop")
            elif isinstance(stmt, ast.Try):
                attempted = outcomes(stmt.body, original_active)
                if "next" in attempted:
                    attempted.remove("next")
                    attempted.update(outcomes(stmt.orelse, original_active))
                for handler in stmt.handlers:
                    attempted.update(outcomes(handler.body, False))
                cleanup = outcomes(stmt.finalbody, original_active)
                paths.update(cleanup - {"next"})
                if "next" in cleanup:
                    paths.update(attempted)
            elif isinstance(stmt, ast.If):
                if isinstance(stmt.test, ast.Constant):
                    paths.update(outcomes(stmt.body if stmt.test.value else stmt.orelse, original_active))
                else:
                    paths.update(outcomes(stmt.body, original_active) | outcomes(stmt.orelse, original_active))
            else:
                paths.add("next")
                if isinstance(stmt, (ast.For, ast.AsyncFor, ast.While, ast.With, ast.AsyncWith)):
                    paths.update(outcomes(stmt.body, original_active) - {"next"})
        return paths

    return outcomes(body) == {"raise"}


def swallowed_cancellation(
    function: ast.AsyncFunctionDef, aliases: dict[str, str],
) -> Iterator[ast.ExceptHandler]:
    for node in local_nodes(function):
        if not isinstance(node, ast.Try):
            continue
        for handler in node.handlers:
            catch_types = handler.type.elts if isinstance(handler.type, ast.Tuple) else [handler.type]
            names = {qualified(item, aliases) for item in catch_types if item is not None}
            broad = handler.type is None or bool(names & {"BaseException", "builtins.BaseException"})
            if broad or names & {"asyncio.CancelledError", "CancelledError"}:
                if not handler_reraises(handler.body, handler.name):
                    yield handler
                break
