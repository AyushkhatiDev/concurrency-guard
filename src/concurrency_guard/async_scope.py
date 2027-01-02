"""Resolve stable Python bindings without importing the scanned module."""
from __future__ import annotations

import ast
import json
from collections import Counter
from collections.abc import Iterator

from concurrency_guard.runtime_keys import PREFIX, literal_key


def scope_nodes(scope: ast.Module | ast.FunctionDef | ast.AsyncFunctionDef) -> Iterator[ast.AST]:
    """Visit executable bindings in this scope without descending into child definitions."""
    pending: list[ast.AST] = list(reversed(scope.body))
    while pending:
        node = pending.pop()
        yield node
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            # Iteration variables belong to the implicit comprehension scope.
            yield from (child for child in ast.walk(node) if isinstance(child, ast.NamedExpr))
            continue
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            pending.extend(reversed(list(ast.iter_child_nodes(node))))


_TRACKED = {
    "asyncio.loop.call_soon",
    "asyncio.loop.call_later",
    "asyncio.loop.call_at",
    "asyncio.loop.call_soon_threadsafe",
    "asyncio.Runner.instance",
    "asyncio.TaskGroup",
    "asyncio.create_task",
    "asyncio.ensure_future",
    "asyncio.gather",
    "asyncio.loop",
    "asyncio.run",
    "asyncio.new_event_loop",
    "asyncio.wait",
    "asyncio.exceptions.CancelledError",
    "asyncio.CancelledError",
    "asyncio.loop.create_task",
    "asyncio.loop.run_forever",
    "asyncio.loop.run_until_complete",
    "asyncio.Runner.instance.run",
    "asyncio.Runner",
    "asyncio.get_event_loop",
    "asyncio.get_running_loop",
    "asyncio",
    "asyncio.shield",
    "asyncio.wait_for",
}


def _canonical(path: str) -> str:
    if path.startswith("asyncio.tasks.") and path[14:] in {
        "create_task", "ensure_future", "gather", "shield", "wait", "wait_for", "ALL_COMPLETED",
    }:
        return "asyncio." + path[14:]
    if path in {"asyncio.runners.Runner", "asyncio.runners.run", "asyncio.exceptions.CancelledError", "asyncio.futures.Future"}:
        return "asyncio." + path.rsplit(".", 1)[1]
    if path.startswith("asyncio.locks.") and path.rsplit(".", 1)[-1] in {
        "Lock", "RLock", "Semaphore", "BoundedSemaphore", "Condition", "Event", "Barrier",
    }:
        return "asyncio." + path.rsplit(".", 1)[1]
    if path.startswith("asyncio.events.") and path.rsplit(".", 1)[-1] in {
        "get_running_loop", "get_event_loop", "new_event_loop",
    } and path.count(".") == 2:
        return "asyncio." + path.rsplit(".", 1)[1]
    if path.startswith(("asyncio.BaseEventLoop.", "asyncio.AbstractEventLoop.", "asyncio.events.BaseEventLoop.", "asyncio.events.AbstractEventLoop.")):
        method = path.rsplit(".", 1)[-1]
        if method in {
            "create_task", "create_future", "call_soon", "call_later",
            "call_at", "call_soon_threadsafe", "run_forever", "run_until_complete",
        }:
            return "asyncio.loop." + method
    if path == "asyncio.taskgroups.TaskGroup":
        return "asyncio.TaskGroup"
    return path


def table_binding(node: ast.AST, names: dict[str, str]) -> str:
    """Encode only bounded tables of known callables, never arbitrary expressions."""
    if not isinstance(node, ast.Dict) or not 1 <= len(node.keys) <= 32:
        return ""
    entries = {}
    for k, v in zip(node.keys, node.values):
        label = literal_key(k, names) if k is not None else None
        if label is None:
            return ""
        value = qualified(v, names)
        entries[label] = value if value in _TRACKED else ""
    return "table:" + json.dumps(entries)


def _member(owner: str, field: str) -> str:
    # Synthetic instance markers are not attributes exported by asyncio.
    path = f"{owner}.{field}"
    if path in {"asyncio.loop", "asyncio.Runner.instance"}:
        return ""
    return _canonical(path)


def _consensus(items: list[ast.expr], names: dict[str, str]) -> str:
    """Only infer a successful lookup if every possible target agrees."""
    if not items or len(items) > 32:
        return ""
    first = qualified(items[0], names)
    if first in _TRACKED and all(qualified(item, names) == first for item in items[1:]):
        return first
    return ""


def qualified(expr: ast.AST, aliases: dict[str, str]) -> str:
    if "@dispatch" in aliases:
        override = aliases.get(f"@{id(expr)}")
        if override is not None:
            return override
    if isinstance(expr, ast.Name):
        binding = aliases.get(expr.id, expr.id)
        if binding.startswith((PREFIX, "table:")):
            return ""
        return _canonical(binding)
    if isinstance(expr, ast.Attribute):
        return _member(qualified(expr.value, aliases), expr.attr)
    if isinstance(expr, ast.Call):
        if (isinstance(expr.func, ast.Attribute) and expr.func.attr == "get"
                and isinstance(expr.func.value, ast.Dict) and len(expr.args) in {1, 2}
                and not expr.keywords and not any(isinstance(a, ast.Starred) for a in expr.args)):
            table = expr.func.value
            lookup = literal_key(expr.args[0], aliases)
            if lookup is not None:
                for k, value in reversed(list(zip(table.keys, table.values))):
                    label = literal_key(k, aliases) if k is not None else None
                    if label is None:
                        return ""
                    if label == lookup:
                        return qualified(value, aliases)
                return qualified(expr.args[1], aliases) if len(expr.args) == 2 else ""
            if not isinstance(expr.args[0], ast.Name) or any(k is None for k in table.keys):
                return ""
            return _consensus([*table.values, *expr.args[1:]], aliases)
        factory = qualified(expr.func, aliases)
        if (factory in {"asyncio.get_running_loop", "asyncio.get_event_loop", "asyncio.new_event_loop"}
                and not expr.args and not expr.keywords):
            return "asyncio.loop"
        if (factory == "operator.attrgetter" and len(expr.args) == 1
                and not expr.keywords):
            field = literal_key(expr.args[0], aliases)
            if field and all(part.isidentifier() for part in field.split(".")):
                return "attrgetter:" + field
        if factory.startswith("attrgetter:") and len(expr.args) == 1 and not expr.keywords:
            owner = qualified(expr.args[0], aliases)
            if owner == "asyncio" or owner.startswith("asyncio."):
                for field in factory.partition(":")[2].split("."):
                    owner = _member(owner, field)
                return owner
        if (factory in {"getattr", "builtins.getattr"} and len(expr.args) in {2, 3}
                and not expr.keywords and not any(isinstance(a, ast.Starred) for a in expr.args)):
            attr = literal_key(expr.args[1], aliases)
            if isinstance(attr, str) and attr.isidentifier():
                owner = qualified(expr.args[0], aliases)
                if owner == "asyncio" or owner.startswith("asyncio."):
                    return _member(owner, attr)
        if factory == "functools.partial" and expr.args and not isinstance(expr.args[0], ast.Starred):
            return qualified(expr.args[0], aliases)
        if factory == "asyncio.Runner":
            return "asyncio.Runner.instance"
    if isinstance(expr, ast.NamedExpr):
        return qualified(expr.value, aliases)
    if isinstance(expr, ast.IfExp):
        if isinstance(expr.test, ast.Constant):
            return qualified(expr.body if expr.test.value else expr.orelse, aliases)
        left = qualified(expr.body, aliases)
        return left if left and left == qualified(expr.orelse, aliases) else ""
    if isinstance(expr, ast.Subscript):
        if isinstance(expr.value, ast.Name):
            binding = aliases.get(expr.value.id, "")
            if binding.startswith("table:"):
                entries: dict[str, str] = json.loads(binding[6:])
                selected = literal_key(expr.slice, aliases)
                if selected is not None:
                    return entries.get(selected, "")
                if isinstance(expr.slice, ast.Name) and len(set(entries.values())) == 1:
                    return next(iter(entries.values()))
                return ""
        key = expr.slice.value if isinstance(expr.slice, ast.Constant) else literal_key(expr.slice, aliases)
        if isinstance(expr.slice, ast.Name) and key is None and isinstance(expr.value, (ast.List, ast.Tuple)):
            return _consensus(expr.value.elts, aliases)
        if isinstance(expr.slice, ast.Name) and key is None and isinstance(expr.value, ast.Dict):
            if any(key_node is None for key_node in expr.value.keys):
                return ""
            return _consensus(expr.value.values, aliases)
        if isinstance(expr.value, ast.Dict) and (isinstance(key, str) or type(key) is int):
            for k, value in reversed(list(zip(expr.value.keys, expr.value.values))):
                if k is None:
                    return ""
                if isinstance(key, str):
                    field_name = literal_key(k, aliases)
                    if field_name is None:
                        return ""
                    if field_name == key:
                        return qualified(value, aliases)
                else:
                    if not (isinstance(k, ast.Constant) and type(k.value) is int):
                        return ""
                    if k.value == key:
                        return qualified(value, aliases)
        if (isinstance(expr.slice, ast.UnaryOp) and isinstance(expr.slice.op, ast.USub)
                and isinstance(expr.slice.operand, ast.Constant) and type(expr.slice.operand.value) is int):
            key = -expr.slice.operand.value
        if (isinstance(expr.value, (ast.List, ast.Tuple)) and type(key) is int
                and -len(expr.value.elts) <= key < len(expr.value.elts)
                and not any(isinstance(v, ast.Starred) for v in expr.value.elts)):
            return qualified(expr.value.elts[key], aliases)
    return ""


def assignment_value(node: ast.AST, names: dict[str, str]) -> str:
    key = literal_key(node, names)
    if key is not None:
        return PREFIX + key
    return qualified(node, names)


def branch_binding(stmt: ast.If, names: dict[str, str]) -> tuple[str, str] | None:
    """Join simple assignments only when every reachable arm agrees."""
    arms = [stmt.body, stmt.orelse]
    if isinstance(stmt.test, ast.Constant):
        arms = [stmt.body if stmt.test.value else stmt.orelse]
    result = None
    for arm in arms:
        if len(arm) != 1:
            return None
        assignment = arm[0]
        if isinstance(assignment, ast.Assign) and len(assignment.targets) == 1:
            target = assignment.targets[0]
        elif isinstance(assignment, ast.AnnAssign) and assignment.value is not None:
            target = assignment.target
        else:
            return None
        if not isinstance(target, ast.Name) or assignment.value is None:
            return None
        value = assignment_value(assignment.value, names)
        if value not in _TRACKED and not value.startswith(PREFIX):
            return None
        pair = (target.id, value)
        if result is not None and pair != result:
            return None
        result = pair
    return result


def stable_names(scope: ast.Module | ast.FunctionDef | ast.AsyncFunctionDef, inherited: dict[str, str]) -> dict[str, str]:
    names = inherited.copy()
    direct = set(scope.body)
    imports: dict[str, set[str]] = {}
    shadowed = ({arg.arg for arg in [*scope.args.posonlyargs, *scope.args.args, *scope.args.kwonlyargs,
                                      scope.args.vararg, scope.args.kwarg] if arg is not None}
                if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)) else set())
    nodes = list(scope_nodes(scope))
    declarations = {node.target for node in nodes if isinstance(node, ast.AnnAssign) and node.value is None}
    for node in nodes:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                local = alias.asname or alias.name.partition(".")[0]
                if isinstance(node, ast.Import):
                    target = alias.name if alias.asname else local
                else:
                    target = "." * node.level + (node.module or "") + "." + alias.name
                imports.setdefault(local, set()).add(target if node in direct else "")
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            if node not in declarations or isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.id not in imports:
                shadowed.add(node.id)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            shadowed.add(node.name)
        elif isinstance(node, ast.NamedExpr) and isinstance(node.target, ast.Name):
            shadowed.add(node.target.id)
        elif type(node).__name__ in {"MatchAs", "MatchStar", "MatchMapping"}:
            capture = getattr(node, "name", None) or getattr(node, "rest", None)
            if capture:
                shadowed.add(capture)
        elif isinstance(node, ast.ExceptHandler) and node.name:
            shadowed.add(node.name)
    for name, targets in imports.items():
        names[name] = next(iter(targets)) if len(targets) == 1 else ""
    names.update(dict.fromkeys(shadowed, ""))
    writes = Counter(n.id for n in nodes if isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del)))
    excluded = {n.name for n in nodes if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.ExceptHandler))}
    excluded.update(getattr(n, "name", None) or getattr(n, "rest", None)
                    for n in nodes if type(n).__name__ in {"MatchAs", "MatchStar", "MatchMapping"})
    for stmt in scope.body:
        if not isinstance(stmt, (ast.Assign, ast.AnnAssign)) or stmt.value is None:
            continue
        if (isinstance(stmt, ast.Assign) and len(stmt.targets) == 1
                and isinstance(stmt.targets[0], (ast.List, ast.Tuple))
                and isinstance(stmt.value, (ast.List, ast.Tuple))
                and len(stmt.targets[0].elts) == len(stmt.value.elts)
                and not any(isinstance(v, ast.Starred) for v in [*stmt.value.elts, *stmt.targets[0].elts])):
            pending = {}
            for slot, item in zip(stmt.targets[0].elts, stmt.value.elts):
                if (isinstance(slot, ast.Name) and writes[slot.id] == 1
                        and slot.id not in imports and slot.id not in excluded):
                    resolved = assignment_value(item, names)
                    if resolved in _TRACKED or resolved.startswith(PREFIX):
                        pending[slot.id] = resolved
            names.update(pending)
            continue
        binding = assignment_value(stmt.value, names)
        if binding not in _TRACKED and not binding.startswith(("attrgetter:", PREFIX)):
            continue
        for assigned in stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]:
            if (isinstance(assigned, ast.Name) and writes[assigned.id] == 1
                    and assigned.id not in imports and assigned.id not in excluded):
                names[assigned.id] = binding
    return names
