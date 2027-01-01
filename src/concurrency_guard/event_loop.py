"""Find synchronous event loop entry points in running coroutines."""
from __future__ import annotations

import ast
from collections.abc import Iterator

from concurrency_guard.async_scope import qualified
from concurrency_guard.discarded import empty_iterable, scoped_statements
from concurrency_guard.iterations import empty_builtin


def nested_runs(function: ast.AsyncFunctionDef, stable: dict[str, str]) -> Iterator[ast.Call]:
    contexts: dict[str, ast.stmt] = {}
    for stmt, names in scoped_statements(function, stable):
        contexts = {key: owner for key, owner in contexts.items()
                    if isinstance(owner, (ast.Assign, ast.AnnAssign))
                    or stmt.lineno <= (owner.end_lineno or owner.lineno)}
        if contexts:
            for target in ast.walk(stmt):
                if isinstance(target, ast.Name) and isinstance(target.ctx, (ast.Store, ast.Del)):
                    contexts.pop(target.id, None)
                elif isinstance(target, ast.NamedExpr):
                    contexts.pop(target.target.id, None)
        if isinstance(stmt, ast.With):
            for item in stmt.items:
                if (isinstance(item.optional_vars, ast.Name) and isinstance(item.context_expr, ast.Call)
                        and qualified(item.context_expr.func, names) == "asyncio.Runner"):
                    contexts[item.optional_vars.id] = stmt
        if (isinstance(stmt, ast.Assign) and len(stmt.targets) == 1
                and isinstance(stmt.targets[0], ast.Name) and isinstance(stmt.value, ast.Call)
                and qualified(stmt.value.func, names) == "asyncio.Runner"):
            contexts[stmt.targets[0].id] = stmt
        elif (isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name)
              and stmt.value is not None and isinstance(stmt.value, ast.Call)
              and qualified(stmt.value.func, names) == "asyncio.Runner"):
            contexts[stmt.target.id] = stmt
        local_names = {**names, **dict.fromkeys(contexts, "asyncio.Runner.instance")} if contexts else names
        pending = [(child, local_names) for child in ast.iter_child_nodes(stmt)]
        if isinstance(stmt, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            pending = [(decorator, local_names) for decorator in stmt.decorator_list]
            if isinstance(stmt, ast.ClassDef):
                pending.extend((base, local_names) for base in stmt.bases)
                pending.extend((kw.value, local_names) for kw in stmt.keywords)
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                pending.extend((item, local_names) for item in [*stmt.args.defaults, *stmt.args.kw_defaults]
                               if item is not None)
        while pending:
            node, scope = pending.pop()
            if isinstance(node, ast.Lambda):
                # Only defaults execute when a lambda is constructed.
                pending.extend((arg, scope) for arg in [*node.args.defaults, *node.args.kw_defaults] if arg is not None)
                continue
            if isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp)):
                inner = scope
                for generator in node.generators:
                    pending.append((generator.iter, inner))
                    if empty_iterable(generator.iter) or empty_builtin(generator.iter, inner):
                        break
                    inner = inner.copy()
                    for target in ast.walk(generator.target):
                        if isinstance(target, ast.Name) and isinstance(target.ctx, ast.Store):
                            inner[target.id] = ""
                    for condition in generator.ifs:
                        pending.append((condition, inner))
                        if isinstance(condition, ast.Constant) and not condition.value:
                            break
                    else:
                        continue
                    break
                else:
                    if isinstance(node, ast.DictComp):
                        pending.extend([(node.key, inner), (node.value, inner)])
                    else:
                        pending.append((node.elt, inner))
                continue
            if isinstance(node, ast.GeneratorExp):
                pending.append((node.generators[0].iter, scope))
                continue
            if isinstance(node, (ast.stmt, ast.ExceptHandler)):
                continue
            if isinstance(node, ast.IfExp) and isinstance(node.test, ast.Constant):
                pending.append((node.body if node.test.value else node.orelse, scope))
                continue
            if isinstance(node, ast.BoolOp):
                for operand in node.values:
                    pending.append((operand, scope))
                    if isinstance(operand, ast.Constant) and bool(operand.value) == isinstance(node.op, ast.Or):
                        break
                continue
            if isinstance(node, ast.Call) and _enters_loop(node, scope):
                yield node
            pending.extend((child, scope) for child in ast.iter_child_nodes(node))


def _enters_loop(call: ast.Call, names: dict[str, str]) -> bool:
    return qualified(call.func, names) in {
        "asyncio.run", "asyncio.runners.run", "asyncio.loop.run_until_complete",
        "asyncio.loop.run_forever", "asyncio.Runner.instance.run",
    }
