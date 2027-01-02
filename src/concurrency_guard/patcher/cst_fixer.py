"""Deterministic LibCST auto-patcher for concurrency locking and idempotency."""

from __future__ import annotations

import ast
import tokenize
from collections import Counter
from dataclasses import dataclass
from difflib import SequenceMatcher
from io import StringIO
from pathlib import Path
from typing import Optional, Union

import libcst as cst
from libcst.codemod import CodemodContext
from libcst.codemod.visitors import AddImportsVisitor
from libcst.metadata import (
    MetadataWrapper,
    ParentNodeProvider,
    PositionProvider,
    QualifiedName,
    QualifiedNameProvider,
    QualifiedNameSource,
)

from concurrency_guard.atomic_io import atomic_write_text
from concurrency_guard.scanner.ast_rules import ASTFinding, scan_source_code
from concurrency_guard.scanner.suppression import SuppressionFilter
from concurrency_guard.source_io import read_patch_source, source_lines


@dataclass(frozen=True)
class PatchSkip:
    """A requested automatic fix that requires manual review."""

    rule_id: str
    function_name: str
    lineno: int
    reason: str


@dataclass(frozen=True)
class PatchResult:
    """Patched source plus targets intentionally left unchanged."""

    code: str
    skipped: tuple[PatchSkip, ...] = ()
    unified_diff: str = ""
    modified: bool = False
    filepath: Optional[str] = None
    applied: tuple[tuple[str, str], ...] = ()


_DYNAMIC_DISPATCH_NAMES = frozenset({"eval", "exec", "getattr", "globals", "locals", "__import__"})


def _dotted_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted_name(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    if isinstance(node, ast.Call):
        return _dotted_name(node.func)
    return ""


def _function_nodes(tree: ast.AST) -> dict[str, list[ast.AST]]:
    nodes: dict[str, list[ast.AST]] = {}
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            nodes.setdefault(node.name, []).append(node)
    return nodes


def _contains_dynamic_or_unpacking(node: ast.AST) -> bool:
    for child in ast.walk(node):
        if not isinstance(child, ast.Call):
            continue
        func_node = child.func
        if isinstance(func_node, ast.Name) and func_node.id in _DYNAMIC_DISPATCH_NAMES:
            return True
        dotted = _dotted_name(func_node)
        if dotted in {f"builtins.{name}" for name in _DYNAMIC_DISPATCH_NAMES}:
            return True
        if any(keyword.arg is None for keyword in child.keywords):
            return True
    return False


def _is_atomic_with(node: Union[ast.With, ast.AsyncWith]) -> bool:
    for item in node.items:
        if isinstance(item.context_expr, ast.Call) and _dotted_name(item.context_expr.func) in {
            "atomic", "transaction.atomic", "django.db.transaction.atomic",
        }:
            return True
    return False


def _is_atomic_decorator(function: ast.AST) -> bool:
    if not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return False
    for dec in function.decorator_list:
        expr = dec.func if isinstance(dec, ast.Call) else dec
        if _dotted_name(expr) in {"atomic", "transaction.atomic", "django.db.transaction.atomic"}:
            return True
    return False


def _finding_is_inside_atomic(function: ast.AST, lineno: int) -> bool:
    return any(
        _is_atomic_with(node)
        and node.lineno <= lineno <= getattr(node, "end_lineno", node.lineno)
        for node in ast.walk(function)
        if isinstance(node, (ast.With, ast.AsyncWith))
    )


def _binding_conflict(tree: ast.AST, name: str, module: str) -> bool:
    """Conservatively reject shadowed imports, including non-Name binding sites."""
    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                if alias.name == "*":
                    return True
                if (alias.asname or alias.name.split(".")[0]) != name:
                    continue
                if isinstance(node, ast.ImportFrom):
                    if node.level or f"{node.module}.{alias.name}" != module:
                        return True
                elif alias.name != module:
                    return True
        elif (
            isinstance(node, ast.Name) and node.id == name and not isinstance(node.ctx, ast.Load)
        ) or (isinstance(node, ast.arg) and node.arg == name):
            return True
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.ExceptHandler)):
            if node.name == name:
                return True
        elif type(node).__name__ in {"MatchAs", "MatchStar", "MatchMapping"} and name in (
            getattr(node, "name", None), getattr(node, "rest", None)
        ):
            return True
    return False


def _django_update_reason(function: ast.AST, lineno: int) -> str | None:
    """Only replace an isolated mutation followed by a save of that same instance."""
    updates = [
        stmt for stmt in ast.walk(function)
        if (isinstance(stmt, ast.AugAssign) and isinstance(stmt.target, ast.Attribute))
        or (isinstance(stmt, ast.Assign) and len(stmt.targets) == 1
            and isinstance(stmt.targets[0], ast.Attribute) and isinstance(stmt.value, ast.BinOp))
    ]
    if len(updates) != 1:
        return "Multiple or ambiguous field updates require manual review."
    update = updates[0]
    assert isinstance(update, (ast.Assign, ast.AugAssign))
    target = update.target if isinstance(update, ast.AugAssign) else update.targets[0]
    if not isinstance(target, ast.Attribute) or not isinstance(target.value, ast.Name):
        return "Nested field updates require manual review."
    receiver = target.value.id
    if any(isinstance(stmt, (ast.Assign, ast.AnnAssign)) and isinstance(stmt.value, ast.Name)
           and stmt.value.id == receiver for stmt in ast.walk(function)):
        return "An alias may observe the assigned F() expression."
    rhs = update.value
    if isinstance(update, ast.Assign):
        if not (isinstance(rhs, ast.BinOp) and isinstance(rhs.left, ast.Attribute)
                and isinstance(rhs.left.value, ast.Name) and rhs.left.value.id == receiver
                and rhs.left.attr == target.attr):
            return "The assignment must read the same model field on its left side."
        rhs = rhs.right
    if any(isinstance(n, ast.Name) and n.id == receiver for n in ast.walk(rhs)):
        return "The calculation depends on another in-memory model value."
    following = [n for n in ast.walk(function)
                 if isinstance(n, ast.Name) and n.id == receiver and n.lineno > update.lineno]
    saves = [
        call.func.value for call in ast.walk(function)
        if isinstance(call, ast.Call) and call.lineno == lineno
        and isinstance(call.func, ast.Attribute) and call.func.attr in {"save", "asave"}
        and isinstance(call.func.value, ast.Name) and call.func.value.id == receiver
    ]
    if len(saves) != 1 or following != saves:
        return "The model may be reused while an F() expression is still assigned."
    if any(isinstance(n, (ast.For, ast.AsyncFor, ast.While)) and
           n.lineno <= update.lineno <= (n.end_lineno or n.lineno) for n in ast.walk(function)):
        return "Repeated updates require an explicit refresh or a queryset update."
    return None


def _preflight_targets(source_code: str, rule_id: str, findings: list[ASTFinding]) -> tuple[set[str], list[PatchSkip]]:
    """Return static targets only; ambiguous source is deliberately not patched."""
    tree = ast.parse(source_code)
    functions = _function_nodes(tree)
    safe: set[str] = set()
    skipped: list[PatchSkip] = []
    for finding in findings:
        function_name = finding.function_name
        lineno = finding.lineno
        candidates = functions.get(function_name, [])
        if len(candidates) != 1:
            skipped.append(PatchSkip(rule_id, function_name, lineno, "Target function is missing or ambiguous; manual review is required."))
            continue
        function = candidates[0]
        if rule_id not in {"CG-025", "CG-033"} and any(
            n is not function and isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
            for n in ast.walk(function)
        ):
            skipped.append(PatchSkip(rule_id, function_name, lineno, "Nested scopes require a site-specific edit."))
        elif _contains_dynamic_or_unpacking(function):
            skipped.append(PatchSkip(rule_id, function_name, lineno, "Dynamic dispatch or **kwargs requires a manual fix."))
        elif rule_id == "CG-004" and any(
            _binding_conflict(tree, name, module) for name, module in (
                ("IntegrityError", "sqlalchemy.exc.IntegrityError"), ("HTTPException", "fastapi.HTTPException")
            )
        ):
            skipped.append(PatchSkip(rule_id, function_name, lineno, "The generated exception bindings may be shadowed."))
        elif rule_id == "CG-009" and _binding_conflict(tree, "FileLock", "filelock.FileLock"):
            skipped.append(PatchSkip(rule_id, function_name, lineno, "The FileLock binding may be shadowed."))
        elif rule_id in {"CG-006", "CG-007"} and any(
            _binding_conflict(tree, name, name) for name in (
                ("asyncio", "_cguard_async_lock") if rule_id == "CG-006" else ("threading", "_cguard_thread_lock")
            )
        ):
            skipped.append(PatchSkip(rule_id, function_name, lineno, "A generated lock or its constructor may be shadowed."))
        elif rule_id == "CG-022" and _binding_conflict(tree, "transaction", "django.db.transaction"):
            skipped.append(PatchSkip(rule_id, function_name, lineno, "The transaction binding may be shadowed."))
        elif rule_id == "CG-022" and any(
            isinstance(node, ast.Call) and node.lineno == lineno
            and isinstance(node.func, ast.Attribute) and node.func.attr in TransactionOnCommitTransformer._DISPATCH_ATTRS
            and any(isinstance(expr, (ast.Call, ast.Await, ast.NamedExpr, ast.Yield, ast.YieldFrom))
                    for arg in [*node.args, *(kw.value for kw in node.keywords)] for expr in ast.walk(arg))
            for node in ast.walk(function)
        ):
            skipped.append(PatchSkip(rule_id, function_name, lineno, "Dispatch arguments have effects that would move to commit time."))
        elif rule_id == "CG-025" and _binding_conflict(tree, "asyncio", "asyncio"):
            skipped.append(PatchSkip(rule_id, function_name, lineno, "The asyncio binding may be shadowed."))
        elif rule_id == "CG-017" and _binding_conflict(tree, "F", "django.db.models.F"):
            skipped.append(PatchSkip(rule_id, function_name, lineno, "The Django F binding may be shadowed."))
        elif rule_id == "CG-009" and isinstance(function, ast.AsyncFunctionDef):
            skipped.append(PatchSkip(rule_id, function_name, lineno, "A blocking FileLock would stall the event loop."))
        elif rule_id == "CG-017" and (reason := _django_update_reason(function, lineno)):
            skipped.append(PatchSkip(rule_id, function_name, lineno, reason))
        elif rule_id == "CG-016" and not _finding_is_inside_atomic(function, lineno):
            skipped.append(PatchSkip(rule_id, function_name, lineno, "select_for_update() must be added inside transaction.atomic() manually."))
        elif rule_id == "CG-022" and any(
            isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store) and n.lineno > lineno
            for n in ast.walk(function)
        ):
            skipped.append(PatchSkip(rule_id, function_name, lineno, "Later assignments can change deferred task arguments."))
        elif rule_id == "CG-022" and any(
            isinstance(n, (ast.For, ast.AsyncFor, ast.While)) and n.lineno <= lineno <= (n.end_lineno or n.lineno)
            for n in ast.walk(function)
        ):
            skipped.append(PatchSkip(rule_id, function_name, lineno, "Capture loop arguments before deferring dispatch."))
        elif rule_id == "CG-022" and not (_finding_is_inside_atomic(function, lineno) or _is_atomic_decorator(function)):
            skipped.append(PatchSkip(rule_id, function_name, lineno, "Premature dispatch outside transaction.atomic() must be manually moved after commit()."))
        else:
            safe.add(function_name)
            if rule_id == "CG-001":
                for n in ast.walk(function):
                    if getattr(n, "lineno", 0) == lineno and isinstance(n, ast.Call):
                        callee = ""
                        if isinstance(n.func, ast.Name):
                            callee = n.func.id
                        elif isinstance(n.func, ast.Attribute):
                            callee = n.func.attr
                        if callee and callee in functions:
                            safe.add(callee)

    skipped_names = {item.function_name for item in skipped}
    return safe - skipped_names, skipped


def _is_select_chain(node: cst.CSTNode) -> bool:
    """Check if node is a select(...) call or chained method call on select(...)."""
    if not isinstance(node, cst.Call):
        return False
    func = node.func
    if isinstance(func, cst.Name) and func.value == "select":
        return True
    if isinstance(func, cst.Attribute) and func.attr.value == "select":
        return True
    if isinstance(func, cst.Attribute) and isinstance(func.value, cst.Call):
        return _is_select_chain(func.value)
    return False


def _chain_has_with_for_update(node: cst.CSTNode) -> bool:
    """Check if with_for_update or select_for_update is called anywhere in the call chain."""
    curr: Optional[cst.CSTNode] = node
    while curr is not None:
        if isinstance(curr, cst.Call):
            if isinstance(curr.func, cst.Attribute) and curr.func.attr.value in ("with_for_update", "select_for_update"):
                return True
            curr = curr.func
        elif isinstance(curr, cst.Attribute):
            if curr.attr.value in ("with_for_update", "select_for_update"):
                return True
            curr = curr.value
        else:
            break
    return False


def _get_module_name(node: Optional[cst.CSTNode]) -> str:
    """Extract dotted module or variable name from CST node."""
    if node is None:
        return ""
    if isinstance(node, cst.Call):
        return _get_module_name(node.func)
    if isinstance(node, cst.Name):
        return node.value
    if isinstance(node, cst.Attribute):
        parent = _get_module_name(node.value)
        return f"{parent}.{node.attr.value}" if parent else node.attr.value
    return ""


class _WithForUpdateChecker(cst.CSTVisitor):
    """Visitor to detect whether a function contains .with_for_update() or .select_for_update()."""

    def __init__(self) -> None:
        super().__init__()
        self.has_with_for_update = False

    def visit_Name(self, node: cst.Name) -> None:
        if node.value in ("with_for_update", "select_for_update"):
            self.has_with_for_update = True


def _func_has_with_for_update(fn: cst.FunctionDef) -> bool:
    """Check if function definition already contains .with_for_update() or .select_for_update()."""
    checker = _WithForUpdateChecker()
    fn.visit(checker)
    return checker.has_with_for_update


def _ensure_import(tree: cst.Module, module_name: str, import_name: str) -> cst.Module:
    """Ensure that import_name is imported from module_name in the module tree."""
    context = CodemodContext()
    AddImportsVisitor.add_needed_import(context, module_name, import_name)
    return AddImportsVisitor(context).transform_module(tree)


def _ensure_module_import(tree: cst.Module, module_name: str) -> cst.Module:
    """Ensure ``import module_name`` exists without disturbing existing trivia."""
    for statement in tree.body:
        if isinstance(statement, cst.SimpleStatementLine):
            for child in statement.body:
                if isinstance(child, cst.Import):
                    for alias in child.names:
                        if _get_module_name(alias.name) == module_name and (
                            alias.asname is None or _get_module_name(alias.asname.name) == module_name
                        ):
                            return tree
    context = CodemodContext()
    AddImportsVisitor.add_needed_import(context, module_name)
    return AddImportsVisitor(context).transform_module(tree)


def _ensure_module_lock(tree: cst.Module, asynchronous: bool) -> cst.Module:
    """Allocate one generated lock at module scope, never once per call."""
    name = "_cguard_async_lock" if asynchronous else "_cguard_thread_lock"
    for statement in tree.body:
        if not isinstance(statement, cst.SimpleStatementLine):
            continue
        for child in statement.body:
            if isinstance(child, cst.Assign) and any(
                isinstance(target.target, cst.Name) and target.target.value == name for target in child.targets
            ):
                return tree
    constructor = "asyncio.Lock()" if asynchronous else "threading.Lock()"
    body: list[Union[cst.SimpleStatementLine, cst.BaseCompoundStatement]] = list(tree.body)
    index = 0
    for position, statement in enumerate(body):
        code = cst.Module([]).code_for_node(statement).lstrip()
        if position == 0 and code.startswith(("\"\"\"", "'''")):
            index = position + 1
        if code.startswith(("import ", "from ")):
            index = position + 1
    legacy_note = "# Shared module lock (replaces with threading.Lock(): per-call allocation)\n" if not asynchronous else ""
    body.insert(index, cst.parse_statement(f"{legacy_note}{name} = {constructor}\n"))
    return tree.with_changes(body=tuple(body))


def _is_shared_mutation(statement: cst.SimpleStatementLine) -> bool:
    """Recognize assignments and built-in mutator calls suitable for lock wrapping."""
    for child in statement.body:
        if (
            isinstance(child, cst.AnnAssign)
            and child.value is not None
            and isinstance(child.target, (cst.Subscript, cst.Attribute))
        ):
            return True
        if isinstance(child, (cst.Assign, cst.AugAssign)):
            targets = child.targets if isinstance(child, cst.Assign) else (child.target,)
            for target in targets:
                expression = target.target if isinstance(target, cst.AssignTarget) else target
                if isinstance(expression, (cst.Subscript, cst.Attribute)):
                    return True
        if isinstance(child, cst.Expr) and isinstance(child.value, cst.Call):
            function = child.value.func
            if isinstance(function, cst.Attribute) and function.attr.value in {
                "append", "appendleft", "extend", "extendleft", "update", "pop",
                "popleft", "popitem", "remove", "discard", "insert", "clear",
                "setdefault", "add", "sort", "reverse",
            }:
                return True
    return False


class SharedStateLockTransformer(cst.CSTTransformer):
    """Wrap targeted shared-state mutations in a standard-library lock context."""

    def __init__(self, target_functions: set[str], asynchronous: bool) -> None:
        self.target_functions = target_functions
        self.asynchronous = asynchronous
        self._stack: list[tuple[bool, int]] = []
        self._active = False
        self._lock_depth = 0

    def visit_FunctionDef(self, node: cst.FunctionDef) -> bool:
        self._stack.append((self._active, self._lock_depth))
        self._active = node.name.value in self.target_functions and (
            node.asynchronous is not None if self.asynchronous else node.asynchronous is None
        )
        self._lock_depth = 0
        return True

    def leave_FunctionDef(self, original_node: cst.FunctionDef, updated_node: cst.FunctionDef) -> cst.FunctionDef:
        if self._stack:
            self._active, self._lock_depth = self._stack.pop()
        else:
            self._active = False
            self._lock_depth = 0
        return updated_node

    def visit_With(self, node: cst.With) -> bool:
        if any("lock" in _get_module_name(item.item).lower() for item in node.items):
            self._lock_depth += 1
        return True

    def leave_With(self, original_node: cst.With, updated_node: cst.With) -> cst.With:
        if any("lock" in _get_module_name(item.item).lower() for item in original_node.items):
            self._lock_depth -= 1
        return updated_node

    def leave_SimpleStatementLine(
        self, original_node: cst.SimpleStatementLine, updated_node: cst.SimpleStatementLine
    ) -> cst.BaseStatement:
        if not self._active or self._lock_depth or not _is_shared_mutation(original_node):
            return updated_node
        prefix = "async with _cguard_async_lock:" if self.asynchronous else "with _cguard_thread_lock:"
        wrapper = cst.parse_statement(f"{prefix}\n    pass\n")
        assert isinstance(wrapper, cst.With)
        return wrapper.with_changes(body=cst.IndentedBlock(body=(updated_node,)))


def _is_write_open(item: cst.WithItem) -> bool:
    """Return whether a with-item opens a file in a destructive/write mode."""
    if not isinstance(item.item, cst.Call) or _get_module_name(item.item.func) not in {"open", "aiofiles.open"}:
        return False
    mode_arg: Optional[cst.BaseExpression] = None
    if len(item.item.args) >= 2 and not item.item.args[1].keyword:
        mode_arg = item.item.args[1].value
    else:
        for arg in item.item.args:
            if arg.keyword is not None and arg.keyword.value == "mode":
                mode_arg = arg.value
                break
    if not isinstance(mode_arg, cst.SimpleString):
        return False
    return any(mode in mode_arg.evaluated_value for mode in "wax+")


class FileLockTransformer(cst.CSTTransformer):
    """Put write-mode ``open`` contexts under a FileLock in targeted functions."""

    def __init__(self, target_functions: set[str]) -> None:
        self.target_functions = target_functions
        self._active = False

    def visit_FunctionDef(self, node: cst.FunctionDef) -> bool:
        self._active = node.name.value in self.target_functions
        return True

    def leave_FunctionDef(self, original_node: cst.FunctionDef, updated_node: cst.FunctionDef) -> cst.FunctionDef:
        if original_node.name.value in self.target_functions:
            self._active = False
        return updated_node

    def leave_With(self, original_node: cst.With, updated_node: cst.With) -> cst.With:
        if not self._active or not any(_is_write_open(item) for item in original_node.items):
            return updated_node
        writes = [item for item in original_node.items if _is_write_open(item)]
        if len(writes) != 1:
            return updated_node
        open_item = writes[0]
        assert isinstance(open_item.item, cst.Call) and open_item.item.args
        literal = open_item.item.args[0].value
        if not isinstance(literal, cst.SimpleString) or not isinstance(literal.evaluated_value, str):
            return updated_node
        path = cst.Module([]).code_for_node(literal)
        wrapper = cst.parse_statement(f"with FileLock({path} + '.lock'):\n    pass\n")
        assert isinstance(wrapper, cst.With)
        return wrapper.with_changes(body=cst.IndentedBlock(body=(updated_node,)))


class WithForUpdateTransformer(cst.CSTTransformer):
    """LibCST transformer that appends .with_for_update() to unlocked select statements."""

    METADATA_DEPENDENCIES = (ParentNodeProvider,)

    def __init__(self, target_functions: Optional[set[str]] = None) -> None:
        super().__init__()
        self.target_functions = target_functions
        self._func_stack: list[tuple[Optional[cst.FunctionDef], bool]] = []
        self._current_async_func: Optional[cst.FunctionDef] = None
        self._func_needs_fix: bool = False

    def visit_FunctionDef(self, node: cst.FunctionDef) -> bool:
        """Inspect function entry."""
        self._func_stack.append((self._current_async_func, self._func_needs_fix))
        if self.target_functions is None:
            self._current_async_func = node
            self._func_needs_fix = not _func_has_with_for_update(node)
        elif node.name.value in self.target_functions:
            self._current_async_func = node
            self._func_needs_fix = True
        else:
            self._current_async_func = None
            self._func_needs_fix = False
        return True

    def leave_FunctionDef(
        self, original_node: cst.FunctionDef, updated_node: cst.FunctionDef
    ) -> cst.FunctionDef:
        """Restore enclosing function state on exit."""
        if self._func_stack:
            self._current_async_func, self._func_needs_fix = self._func_stack.pop()
        else:
            self._current_async_func = None
            self._func_needs_fix = False
        return updated_node

    def leave_Call(self, original_node: cst.Call, updated_node: cst.Call) -> cst.Call:
        """Append .with_for_update() to select(...) chains or .select_for_update() to Tortoise ORM queries."""
        if not (self._current_async_func and self._func_needs_fix):
            return updated_node

        # 1. SQLAlchemy / SQLModel select(...) chain
        if _is_select_chain(original_node):
            parent = self.get_metadata(ParentNodeProvider, original_node)
            if isinstance(parent, cst.Attribute) and parent.value is original_node:
                return updated_node
            if _chain_has_with_for_update(original_node) or _chain_has_with_for_update(updated_node):
                return updated_node
            return cst.Call(
                func=cst.Attribute(
                    value=updated_node,
                    attr=cst.Name("with_for_update"),
                ),
                args=[],
            )

        # A model-level row lock needs a transaction spanning the subsequent save.
        return updated_node


class IdempotencyHeaderTransformer(cst.CSTTransformer):
    """LibCST transformer that appends idempotency_key parameter to POST route handlers."""

    def __init__(self, target_functions: Optional[set[str]] = None) -> None:
        super().__init__()
        self.target_functions = target_functions

    def leave_FunctionDef(
        self, original_node: cst.FunctionDef, updated_node: cst.FunctionDef
    ) -> cst.FunctionDef:
        """Append idempotency_key: str = Header(..., alias='Idempotency-Key') to parameters."""
        if original_node.asynchronous is None:
            return updated_node

        if (
            self.target_functions is not None
            and original_node.name.value not in self.target_functions
        ):
            return updated_node

        # Idempotency check: prevent duplicate parameter injection if already present
        all_params = (
            list(updated_node.params.params)
            + list(updated_node.params.kwonly_params)
            + list(updated_node.params.posonly_params)
        )
        for param in all_params:
            param_name = param.name.value.lower()
            if "idempotency" in param_name:
                return updated_node
            if param.default and "idempotency" in str(param.default).lower():
                return updated_node

        parsed_fn = cst.parse_statement(
            'def _(idempotency_key: str = Header(..., alias="Idempotency-Key")): pass'
        )
        assert isinstance(parsed_fn, cst.FunctionDef)
        new_param = parsed_fn.params.params[0]

        has_star_arg = (
            updated_node.params.star_arg is not None
            and not isinstance(updated_node.params.star_arg, cst.MaybeSentinel)
        )
        has_kwonly = bool(updated_node.params.kwonly_params)

        if has_star_arg or has_kwonly:
            if updated_node.params.kwonly_params:
                old_kwonly = list(updated_node.params.kwonly_params)
                last = old_kwonly[-1]
                if isinstance(last.comma, cst.Comma) and isinstance(
                    last.comma.whitespace_after, cst.ParenthesizedWhitespace
                ):
                    pw = last.comma.whitespace_after
                    updated_prev_comma = cst.Comma(
                        whitespace_after=cst.ParenthesizedWhitespace(
                            first_line=pw.first_line,
                            empty_lines=pw.empty_lines,
                            indent=pw.indent,
                            last_line=cst.SimpleWhitespace("    "),
                        )
                    )
                    old_kwonly[-1] = last.with_changes(comma=updated_prev_comma)
                    new_param = new_param.with_changes(comma=last.comma)
                    new_kwonly = tuple(old_kwonly + [new_param])
                else:
                    old_kwonly[-1] = last.with_changes(
                        comma=cst.Comma(whitespace_after=cst.SimpleWhitespace(" "))
                    )
                    new_kwonly = tuple(old_kwonly + [new_param])
                new_params_obj = updated_node.params.with_changes(kwonly_params=new_kwonly)
            else:
                star = updated_node.params.star_arg
                if isinstance(star, (cst.Param, cst.ParamStar)):
                    if isinstance(star.comma, cst.Comma) and isinstance(
                        star.comma.whitespace_after, cst.ParenthesizedWhitespace
                    ):
                        pw = star.comma.whitespace_after
                        updated_star_comma = cst.Comma(
                            whitespace_after=cst.ParenthesizedWhitespace(
                                first_line=pw.first_line,
                                empty_lines=pw.empty_lines,
                                indent=pw.indent,
                                last_line=cst.SimpleWhitespace("    "),
                            )
                        )
                        updated_star = star.with_changes(comma=updated_star_comma)
                        new_param = new_param.with_changes(comma=star.comma)
                    else:
                        updated_star = star.with_changes(
                            comma=cst.Comma(whitespace_after=cst.SimpleWhitespace(" "))
                        )
                    new_params_obj = updated_node.params.with_changes(
                        star_arg=updated_star, kwonly_params=(new_param,)
                    )
                else:
                    new_params_obj = updated_node.params.with_changes(kwonly_params=(new_param,))
        else:
            old_params = list(updated_node.params.params)
            if old_params:
                last = old_params[-1]
                if isinstance(last.comma, cst.Comma) and isinstance(
                    last.comma.whitespace_after, cst.ParenthesizedWhitespace
                ):
                    pw = last.comma.whitespace_after
                    updated_prev_comma = cst.Comma(
                        whitespace_after=cst.ParenthesizedWhitespace(
                            first_line=pw.first_line,
                            empty_lines=pw.empty_lines,
                            indent=pw.indent,
                            last_line=cst.SimpleWhitespace("    "),
                        )
                    )
                    old_params[-1] = last.with_changes(comma=updated_prev_comma)
                    new_param = new_param.with_changes(comma=last.comma)
                    new_params = tuple(old_params + [new_param])
                else:
                    old_params[-1] = last.with_changes(
                        comma=cst.Comma(whitespace_after=cst.SimpleWhitespace(" "))
                    )
                    new_params = tuple(old_params + [new_param])
            else:
                if updated_node.params.star_kwarg is not None:
                    new_param = new_param.with_changes(
                        comma=cst.Comma(whitespace_after=cst.SimpleWhitespace(" "))
                    )
                new_params = (new_param,)
            new_params_obj = updated_node.params.with_changes(params=new_params)

        return updated_node.with_changes(params=new_params_obj)


class IntegrityErrorGuardTransformer(cst.CSTTransformer):
    """LibCST transformer wrapping await session.commit() in try/except IntegrityError."""

    def __init__(self, target_functions: Optional[set[str]] = None) -> None:
        super().__init__()
        self.target_functions = target_functions
        self._current_func: Optional[str] = None
        self._inside_integrity_try: int = 0

    def visit_Try(self, node: cst.Try) -> bool:
        for handler in node.handlers:
            if handler.type is not None and "IntegrityError" in cst.Module([]).code_for_node(handler.type):
                self._inside_integrity_try += 1
        return True

    def leave_Try(self, original_node: cst.Try, updated_node: cst.Try) -> cst.Try:
        for handler in original_node.handlers:
            if handler.type is not None and "IntegrityError" in cst.Module([]).code_for_node(handler.type):
                self._inside_integrity_try = max(0, self._inside_integrity_try - 1)
        return updated_node

    def visit_FunctionDef(self, node: cst.FunctionDef) -> bool:
        """Inspect function entry."""
        if node.asynchronous is not None and (
            self.target_functions is None or node.name.value in self.target_functions
        ):
            self._current_func = node.name.value
        return True

    def leave_FunctionDef(
        self, original_node: cst.FunctionDef, updated_node: cst.FunctionDef
    ) -> cst.FunctionDef:
        """Clear state on function exit."""
        if original_node.asynchronous is not None and self._current_func == original_node.name.value:
            self._current_func = None
        return updated_node

    def leave_SimpleStatementLine(
        self, original_node: cst.SimpleStatementLine, updated_node: cst.SimpleStatementLine
    ) -> cst.BaseStatement:
        """Replace await session.commit() with try...except IntegrityError."""
        if not self._current_func or self._inside_integrity_try > 0:
            return updated_node

        session_name: Optional[str] = None
        for expr in original_node.body:
            if isinstance(expr, cst.Expr) and isinstance(expr.value, cst.Await):
                call = expr.value.expression
                if (
                    isinstance(call, cst.Call)
                    and isinstance(call.func, cst.Attribute)
                    and call.func.attr.value == "commit"
                ):
                    session_name = _get_module_name(call.func.value) or "db"
                    break

        if session_name:
            try_stmt = cst.parse_statement(
                f"""try:
    await {session_name}.commit()
except IntegrityError:
    await {session_name}.rollback()
    raise HTTPException(status_code=409, detail="Concurrent conflict: resource already exists")
"""
            )
            return try_stmt

        return updated_node


def _is_django_manager_expression(node: cst.BaseExpression) -> bool:
    """Check whether an expression is a Django ``Model.objects`` manager."""
    return isinstance(node, cst.Attribute) and node.attr.value == "objects"


class DjangoSelectForUpdateTransformer(cst.CSTTransformer):
    """Insert select_for_update() between Django's objects manager and fetch call."""

    METADATA_DEPENDENCIES = (PositionProvider,)

    def __init__(self, target_functions: set[str]) -> None:
        self.target_functions = target_functions
        self.target_sites: set[tuple[int, int]] | None = None
        self._active = False
        self._atomic_depth = 0

    def visit_FunctionDef(self, node: cst.FunctionDef) -> bool:
        self._active = node.name.value in self.target_functions
        return True

    def leave_FunctionDef(
        self, original_node: cst.FunctionDef, updated_node: cst.FunctionDef
    ) -> cst.FunctionDef:
        if original_node.name.value in self.target_functions:
            self._active = False
            self._atomic_depth = 0
        return updated_node

    def visit_With(self, node: cst.With) -> bool:
        if self._active and any(_get_module_name(item.item) in {"atomic", "transaction.atomic", "django.db.transaction.atomic"} for item in node.items):
            self._atomic_depth += 1
        return True

    def leave_With(self, original_node: cst.With, updated_node: cst.With) -> cst.With:
        if self._active and any(_get_module_name(item.item) in {"atomic", "transaction.atomic", "django.db.transaction.atomic"} for item in original_node.items):
            self._atomic_depth -= 1
        return updated_node

    def leave_Call(self, original_node: cst.Call, updated_node: cst.Call) -> cst.Call:
        """Rewrite Model.objects.get/filter into a select_for_update manager chain."""
        if not self._active or not self._atomic_depth or not isinstance(original_node.func, cst.Attribute):
            return updated_node
        if original_node.func.attr.value not in {"get", "filter", "first", "last", "aget", "afirst", "alast"}:
            return updated_node
        if self.target_sites is not None:
            start = self.get_metadata(PositionProvider, original_node).start
            if (start.line, start.column) not in self.target_sites:
                return updated_node
        manager = original_node.func.value
        if not _is_django_manager_expression(manager):
            return updated_node
        locked_manager = cst.Call(
            func=cst.Attribute(value=manager, attr=cst.Name("select_for_update")),
            args=(),
        )
        assert isinstance(updated_node.func, cst.Attribute)
        return updated_node.with_changes(func=updated_node.func.with_changes(value=locked_manager))


class DjangoFExpressionTransformer(cst.CSTTransformer):
    """Replace in-memory Django model attribute arithmetic with atomic F() expressions."""

    def __init__(self, target_functions: set[str]) -> None:
        self.target_functions = target_functions
        self._active = False

    def visit_FunctionDef(self, node: cst.FunctionDef) -> bool:
        self._active = node.name.value in self.target_functions
        return True

    def leave_FunctionDef(
        self, original_node: cst.FunctionDef, updated_node: cst.FunctionDef
    ) -> cst.FunctionDef:
        if original_node.name.value in self.target_functions:
            self._active = False
        return updated_node

    def leave_AugAssign(
        self, original_node: cst.AugAssign, updated_node: cst.AugAssign
    ) -> Union[cst.AugAssign, cst.Assign]:
        if not self._active or not isinstance(original_node.target, cst.Attribute):
            return updated_node
        attr_name = original_node.target.attr.value
        op: Optional[cst.BaseBinaryOp] = None
        if isinstance(original_node.operator, cst.SubtractAssign):
            op = cst.Subtract()
        elif isinstance(original_node.operator, cst.AddAssign):
            op = cst.Add()
        elif isinstance(original_node.operator, cst.MultiplyAssign):
            op = cst.Multiply()
        if op is not None:
            f_call = cst.Call(
                func=cst.Name("F"),
                args=[cst.Arg(cst.SimpleString(f'"{attr_name}"'))],
            )
            rhs = original_node.value
            # Augmented assignment evaluates the complete RHS before the operator.
            if not isinstance(rhs, (cst.Name, cst.Integer, cst.Float, cst.Attribute, cst.Call, cst.Subscript)):
                rhs = rhs.with_changes(lpar=(cst.LeftParen(), *rhs.lpar),
                                       rpar=(*rhs.rpar, cst.RightParen()))
            bin_op = cst.BinaryOperation(left=f_call, operator=op, right=rhs)
            return cst.Assign(
                targets=[cst.AssignTarget(target=original_node.target)],
                value=bin_op,
            )
        return updated_node

    def leave_Assign(
        self, original_node: cst.Assign, updated_node: cst.Assign
    ) -> cst.Assign:
        if not self._active or len(original_node.targets) != 1:
            return updated_node
        target = original_node.targets[0].target
        if not isinstance(target, cst.Attribute) or not isinstance(original_node.value, cst.BinaryOperation):
            return updated_node
        attr_name = target.attr.value
        binop = original_node.value
        if isinstance(binop.left, cst.Attribute) and binop.left.attr.value == attr_name:
            f_call = cst.Call(
                func=cst.Name("F"),
                args=[cst.Arg(cst.SimpleString(f'"{attr_name}"'))],
            )
            new_binop = binop.with_changes(left=f_call)
            return updated_node.with_changes(value=new_binop)
        return updated_node


class TransactionOnCommitTransformer(cst.CSTTransformer):
    """LibCST transformer wrapping premature task dispatch inside Django transaction.atomic()
    with transaction.on_commit(lambda: ...).

    Transforms:
        with transaction.atomic():
            ...
            my_task.delay(order.id)

    Into:
        with transaction.atomic():
            ...
            transaction.on_commit(lambda: my_task.delay(order.id))
    """

    _DISPATCH_ATTRS: frozenset[str] = frozenset({
        "delay", "apply_async", "send", "send_with_options",
    })

    def __init__(self, target_functions: Optional[set[str]] = None) -> None:
        super().__init__()
        self.target_functions = target_functions
        self._stack: list[tuple[bool, int, bool]] = []
        self._active = False
        self._atomic_depth = 0
        self._func_decorated_atomic = False

    def visit_FunctionDef(self, node: cst.FunctionDef) -> bool:
        self._stack.append((self._active, self._atomic_depth, self._func_decorated_atomic))
        self._active = (
            self.target_functions is None
            or node.name.value in self.target_functions
        )
        self._atomic_depth = 0
        self._func_decorated_atomic = False
        if self._active:
            for dec in node.decorators:
                dec_name = _get_module_name(dec.decorator)
                if dec_name in ("atomic", "transaction.atomic", "django.db.transaction.atomic"):
                    self._func_decorated_atomic = True
                    self._atomic_depth += 1
                    break
        return True

    def leave_FunctionDef(
        self, original_node: cst.FunctionDef, updated_node: cst.FunctionDef
    ) -> cst.FunctionDef:
        if self._stack:
            self._active, self._atomic_depth, self._func_decorated_atomic = self._stack.pop()
        else:
            self._active = False
            self._atomic_depth = 0
            self._func_decorated_atomic = False
        return updated_node

    def visit_With(self, node: cst.With) -> bool:
        if self._active:
            for item in node.items:
                mod_name = _get_module_name(item.item)
                if mod_name in ("atomic", "transaction.atomic", "django.db.transaction.atomic"):
                    self._atomic_depth += 1
                    break
        return True

    def leave_With(self, original_node: cst.With, updated_node: cst.With) -> cst.With:
        if self._active:
            for item in original_node.items:
                mod_name = _get_module_name(item.item)
                if mod_name in ("atomic", "transaction.atomic", "django.db.transaction.atomic"):
                    self._atomic_depth -= 1
                    break
        return updated_node

    def _is_dispatch_call(self, node: cst.Call) -> bool:
        """Check if the call is a task dispatch: foo.delay(...), foo.apply_async(...)."""
        return bool(isinstance(node.func, cst.Attribute) and node.func.attr.value in self._DISPATCH_ATTRS)

    def _is_on_commit_wrapped(self, node: cst.CSTNode) -> bool:
        """Check if the expression is already wrapped in transaction.on_commit."""
        if isinstance(node, cst.Call):
            name = _get_module_name(node.func)
            if name in ("transaction.on_commit", "on_commit"):
                return True
        return False

    def leave_Expr(self, original_node: cst.Expr, updated_node: cst.Expr) -> cst.Expr:
        if not self._active or not self._atomic_depth:
            return updated_node

        if isinstance(updated_node.value, cst.Call):
            call = updated_node.value
            if self._is_on_commit_wrapped(call):
                return updated_node
            if self._is_dispatch_call(call):
                new_call = cst.Call(
                    func=cst.Attribute(value=cst.Name("transaction"), attr=cst.Name("on_commit")),
                    args=[cst.Arg(value=cst.Lambda(params=cst.Parameters(), body=call))],
                )
                return updated_node.with_changes(value=new_call)

        return updated_node


class AsyncSleepTransformer(cst.CSTTransformer):
    """LibCST transformer rewriting synchronous time.sleep(...) calls inside async def
    functions into await asyncio.sleep(...).

    Transforms:
        async def handler():
            time.sleep(1)

    Into:
        async def handler():
            await asyncio.sleep(1)
    """

    def __init__(self, target_functions: Optional[set[str]] = None) -> None:
        super().__init__()
        self.target_functions = target_functions
        self._active: list[bool] = []
        self.target_lines: set[int] | None = None

    METADATA_DEPENDENCIES = (PositionProvider, QualifiedNameProvider)

    def visit_FunctionDef(self, node: cst.FunctionDef) -> bool:
        self._active.append(node.asynchronous is not None and
                            (self.target_functions is None or node.name.value in self.target_functions))
        return True

    def leave_FunctionDef(
        self, original_node: cst.FunctionDef, updated_node: cst.FunctionDef
    ) -> cst.FunctionDef:
        self._active.pop()
        return updated_node

    def visit_ClassDef(self, node: cst.ClassDef) -> bool:
        self._active.append(False)
        return True

    def leave_ClassDef(self, original_node: cst.ClassDef, updated_node: cst.ClassDef) -> cst.ClassDef:
        self._active.pop()
        return updated_node

    def _rewrite_delay(self, value: cst.BaseExpression) -> cst.BaseExpression:
        if not self._active or not self._active[-1]:
            return value
        call = value.expression if isinstance(value, cst.Await) else value
        if not isinstance(call, cst.Call):
            return value
        if self.target_lines is not None:
            if self.get_metadata(PositionProvider, call).start.line not in self.target_lines:
                return value
            names = self.get_metadata(QualifiedNameProvider, call.func)
            if names != {QualifiedName("time.sleep", QualifiedNameSource.IMPORT)}:
                return value
        else:
            qnames = self.get_metadata(QualifiedNameProvider, call.func, set())
            if qnames:
                if qnames != {QualifiedName("time.sleep", QualifiedNameSource.IMPORT)}:
                    return value
            elif _get_module_name(call.func) != "time.sleep":
                return value
        # asyncio.sleep accepts an extra result argument and silently accepts
        # negative delays. Neither is a valid time.sleep invocation.
        if len(call.args) != 1 or call.args[0].keyword or call.args[0].star:
            return value
        delay = call.args[0].value
        if isinstance(delay, cst.UnaryOperation) and isinstance(delay.operator, cst.Minus):
            return value
        replacement = call.with_changes(
            func=cst.Attribute(value=cst.Name("asyncio"), attr=cst.Name("sleep"))
        )
        if isinstance(value, cst.Await):
            return value.with_changes(expression=replacement)
        return cst.Await(expression=replacement)

    def leave_Expr(self, original_node: cst.Expr, updated_node: cst.Expr) -> cst.Expr:
        return updated_node.with_changes(value=self._rewrite_delay(original_node.value))

    def leave_Assign(self, original_node: cst.Assign, updated_node: cst.Assign) -> cst.Assign:
        return updated_node.with_changes(value=self._rewrite_delay(original_node.value))

    def leave_AnnAssign(self, original_node: cst.AnnAssign, updated_node: cst.AnnAssign) -> cst.AnnAssign:
        if original_node.value is None:
            return updated_node
        return updated_node.with_changes(value=self._rewrite_delay(original_node.value))

    def leave_Return(self, original_node: cst.Return, updated_node: cst.Return) -> cst.Return:
        if original_node.value is None:
            return updated_node
        return updated_node.with_changes(value=self._rewrite_delay(original_node.value))


class CancelledErrorReraiseTransformer(cst.CSTTransformer):
    """Preserve cancellation before reported broad exception handlers."""

    METADATA_DEPENDENCIES = (PositionProvider,)

    def __init__(self, handler_lines: set[int], asyncio_name: str = "asyncio") -> None:
        self.handler_lines = handler_lines
        self.asyncio_name = asyncio_name

    def leave_Try(self, original_node: cst.Try, updated_node: cst.Try) -> cst.Try:
        handlers: list[cst.ExceptHandler] = []
        for original, handler in zip(original_node.handlers, updated_node.handlers):
            if self.get_metadata(PositionProvider, original).start.line in self.handler_lines:
                handlers.append(cst.ExceptHandler(
                    type=cst.Attribute(cst.Name(self.asyncio_name), cst.Name("CancelledError")),
                    body=cst.IndentedBlock((cst.SimpleStatementLine((cst.Raise(),)),)),
                ))
            handlers.append(handler)
        return updated_node.with_changes(handlers=handlers)


def apply_all_fixes_with_report(
    source_code: str,
    rules: Optional[set[str]] = None,
    selected_rules: Optional[set[str]] = None,
    filepath: Optional[Union[Path, str]] = None,
    dry_run: bool = False,
    write_to_disk: bool = True,
    encoding: str = "utf-8",
) -> PatchResult:
    """Apply only statically validated fixes and report skipped targets."""
    if selected_rules is not None:
        effective_rules = {r.upper() for r in selected_rules}
    elif rules is not None:
        effective_rules = {r.upper() for r in rules}
    else:
        effective_rules = {
            "CG-001",
            "CG-002",
            "CG-004",
            "CG-006",
            "CG-007",
            "CG-009",
            "CG-016",
            "CG-017",
            "CG-022",
            "CG-025",
            "CG-033",
            "CG-035",
            "CG-036",
            "CG-037",
        }
    current_code = source_code
    applied: list[tuple[str, str]] = []
    suppressions = SuppressionFilter()
    skipped: list[PatchSkip] = []

    scanned_revision: str | None = None
    revision_findings: list[ASTFinding] = []
    ignored_targets: set[tuple[str, str]] = set()

    def analyze(code: str) -> list[ASTFinding]:
        nonlocal scanned_revision, revision_findings
        if code != scanned_revision:
            suppressions.parse_source(code, filepath="<memory>")
            raw = scan_source_code(code)
            revision_findings = suppressions.filter_findings(raw, file_path=None)
            ignored_targets.clear()
            active_ids = {id(item) for item in revision_findings}
            ignored_targets.update((item.rule_id, item.function_name) for item in raw if id(item) not in active_ids)
            scanned_revision = code
        return revision_findings

    mapped_revision: str | None = None
    input_lines: dict[int, int] = {}

    def original_line(finding: ASTFinding) -> int:
        """Map unchanged lines once per revision, even with many manual findings."""
        nonlocal mapped_revision
        if current_code == source_code:
            return finding.lineno
        if mapped_revision != current_code:
            input_lines.clear()
            matcher = SequenceMatcher(None, source_lines(current_code), source_lines(source_code))
            for block in matcher.get_matching_blocks():
                for offset in range(1, block.size + 1):
                    input_lines[block.a + offset] = block.b + offset
            mapped_revision = current_code
        return input_lines.get(finding.lineno, 0)

    def _verify_gate(
        candidate_code: str,
        previous_code: str,
        rule_id: str,
        target_funcs: set[str],
        target_lines: Optional[set[int]] = None,
    ) -> str:
        """In-memory Post-Patch Verification Gate.

        Guarantees:
        1. Valid Python syntax via ast.parse().
        2. Valid CST tree via cst.parse_module().
        3. AST scanner executes cleanly without crashing.
        If verification fails, abort patching candidate and return previous_code.
        """
        if candidate_code == previous_code:
            skipped.extend(PatchSkip(rule_id, fn, 0, "No verified rewrite for this pattern.")
                           for fn in sorted(target_funcs))
            return previous_code

        try:
            compile(candidate_code, str(filepath or "<memory>"), "exec", dont_inherit=True)
            cst.parse_module(candidate_code)
        except Exception as exc:  # noqa: BLE001
            for fn in target_funcs:
                skipped.append(
                    PatchSkip(
                        rule_id,
                        fn,
                        0,
                        f"Post-patch syntax verification gate failed: {exc}",
                    )
                )
            return previous_code

        try:
            before = analyze(previous_code)
            remaining = analyze(candidate_code)

            def counts(items: list[ASTFinding], code: str) -> Counter[tuple[str, str, str, str]]:
                lines = source_lines(code)
                return Counter(
                    (f.rule_id, f.function_name, f.message,
                     lines[f.lineno - 1].strip() if 0 < f.lineno <= len(lines) else "")
                    for f in items
                )

            if counts(remaining, candidate_code) - counts(before, previous_code):
                skipped.extend(PatchSkip(rule_id, fn, 0, "Rewrite introduces a new finding.")
                               for fn in sorted(target_funcs))
                return previous_code
            unresolved = [f for f in remaining if f.rule_id == rule_id and f.function_name in target_funcs]
            if target_lines is not None:
                # A manual-only handler may remain in the same function after line shifts.
                untargeted = {(f.function_name, f.lineno) for f in before
                              if f.rule_id == rule_id and f.lineno not in target_lines}
                matches = SequenceMatcher(None, source_lines(previous_code), source_lines(candidate_code),
                                          autojunk=False).get_matching_blocks()
                preserved = {(fn, line + block.b - block.a) for fn, line in untargeted
                             for block in matches if block.a < line <= block.a + block.size}
                unresolved = [f for f in unresolved if (f.function_name, f.lineno) not in preserved]
            if unresolved:
                unresolved_names = {f.function_name for f in unresolved}
                skipped.extend(
                    PatchSkip(rule_id, f.function_name, original_line(f),
                              "Targeted finding remains after rewrite.")
                    for f in before if f.rule_id == rule_id and f.function_name in unresolved_names
                )
                return previous_code
        except Exception as exc:  # noqa: BLE001
            for fn in target_funcs:
                skipped.append(
                    PatchSkip(
                        rule_id,
                        fn,
                        0,
                        f"Post-patch scanner verification gate failed: {exc}",
                    )
                )
            return previous_code

        applied.extend(
            (rule_id, name) for name in sorted({
                item.function_name for item in before
                if item.rule_id == rule_id and item.function_name in target_funcs
                and (target_lines is None or item.lineno in target_lines)
            })
        )
        return candidate_code

    def targets_for(rule_id: str) -> set[str]:
        current_findings = analyze(current_code)
        matches = [finding for finding in current_findings if finding.rule_id == rule_id]
        if not matches:
            return set()
        targets, skipped_targets = _preflight_targets(current_code, rule_id, matches)
        if skipped_targets and current_code != source_code:
            locations = {item.lineno: original_line(item) for item in matches}
            skipped_targets = [
                PatchSkip(s.rule_id, s.function_name, locations.get(s.lineno, 0), s.reason)
                for s in skipped_targets
            ]
        skipped.extend(skipped_targets)
        if rule_id != "CG-025":
            for name in sorted(targets.copy()):
                if (rule_id, name) in ignored_targets:
                    targets.remove(name)
                    skipped.append(PatchSkip(rule_id, name, 0, "Function contains suppressed sites for this rule."))
        return targets

    # 1. CG-001: WithForUpdateTransformer
    if "CG-001" in effective_rules:
        cg001_targets = targets_for("CG-001")
        if cg001_targets:
            tree = cst.parse_module(current_code)
            wrapper = MetadataWrapper(tree)
            candidate = wrapper.visit(
                WithForUpdateTransformer(target_functions=cg001_targets)
            ).code
            current_code = _verify_gate(candidate, current_code, "CG-001", cg001_targets)

    if "CG-002" in effective_rules:
        skipped.extend(
            PatchSkip(f.rule_id, f.function_name, original_line(f),
                      "Implement durable request deduplication before changing the request contract.")
            for f in analyze(current_code) if f.rule_id == "CG-002"
        )

    # 3. CG-004: IntegrityErrorGuardTransformer
    if "CG-004" in effective_rules:
        cg004_targets = targets_for("CG-004")
        if cg004_targets:
            tree = cst.parse_module(current_code)
            tree = tree.visit(IntegrityErrorGuardTransformer(target_functions=cg004_targets))
            tree = _ensure_import(tree, "sqlalchemy.exc", "IntegrityError")
            tree = _ensure_import(tree, "fastapi", "HTTPException")
            current_code = _verify_gate(tree.code, current_code, "CG-004", cg004_targets)

    # 4. CG-006: protect async shared-state mutations.
    if "CG-006" in effective_rules:
        targets = targets_for("CG-006")
        if targets:
            tree = cst.parse_module(current_code).visit(
                SharedStateLockTransformer(targets, asynchronous=True)
            )
            tree = _ensure_module_import(tree, "asyncio")
            candidate = _ensure_module_lock(tree, asynchronous=True).code
            current_code = _verify_gate(candidate, current_code, "CG-006", targets)

    # 5. CG-007: protect threaded shared-state mutations.
    if "CG-007" in effective_rules:
        targets = targets_for("CG-007")
        if targets:
            tree = cst.parse_module(current_code).visit(
                SharedStateLockTransformer(targets, asynchronous=False)
            )
            tree = _ensure_module_import(tree, "threading")
            candidate = _ensure_module_lock(tree, asynchronous=False).code
            current_code = _verify_gate(candidate, current_code, "CG-007", targets)

    # 6. CG-009 is concurrent file overwrite. CG-008 is accepted for callers
    # that used the pre-release file-rule identifier.
    if {"CG-008", "CG-009"}.intersection(effective_rules):
        targets = targets_for("CG-009")
        if targets:
            tree = cst.parse_module(current_code).visit(FileLockTransformer(targets))
            candidate = _ensure_import(tree, "filelock", "FileLock").code
            current_code = _verify_gate(candidate, current_code, "CG-009", targets)

    # 7. CG-016: lock a Django ORM fetch before its read-modify-write sequence.
    if "CG-016" in effective_rules:
        targets = targets_for("CG-016")
        if targets:
            lock_transformer = DjangoSelectForUpdateTransformer(targets)
            lines = source_lines(current_code)
            # AST columns are UTF-8 byte offsets. LibCST counts characters.
            lock_transformer.target_sites = {
                (f.lineno, len(lines[f.lineno - 1].encode()[:f.col_offset].decode()))
                for f in analyze(current_code) if f.rule_id == "CG-016" and f.col_offset is not None
            }
            candidate = MetadataWrapper(cst.parse_module(current_code)).visit(lock_transformer).code
            current_code = _verify_gate(candidate, current_code, "CG-016", targets)

    # 8. CG-017: replace in-memory Django arithmetic with atomic F() expression
    if "CG-017" in effective_rules:
        targets = targets_for("CG-017")
        if targets:
            tree = cst.parse_module(current_code).visit(DjangoFExpressionTransformer(targets))
            candidate = _ensure_import(tree, "django.db.models", "F").code
            current_code = _verify_gate(candidate, current_code, "CG-017", targets)

    # 9. CG-022: wrap premature Django task dispatch in transaction.on_commit()
    if "CG-022" in effective_rules:
        targets = targets_for("CG-022")
        if targets:
            tree = cst.parse_module(current_code).visit(TransactionOnCommitTransformer(target_functions=targets))
            candidate = _ensure_import(tree, "django.db", "transaction").code
            current_code = _verify_gate(candidate, current_code, "CG-022", targets)

    # 10. CG-025: replace time.sleep() inside async def with await asyncio.sleep()
    if "CG-025" in effective_rules:
        targets = targets_for("CG-025")
        if targets:
            transformer = AsyncSleepTransformer(target_functions=targets)
            transformer.target_lines = {item.lineno for item in analyze(current_code) if item.rule_id == "CG-025"}
            tree = MetadataWrapper(cst.parse_module(current_code)).visit(transformer)
            candidate = _ensure_module_import(tree, "asyncio").code
            current_code = _verify_gate(candidate, current_code, "CG-025", targets)

    if "CG-033" in effective_rules:
        findings = analyze(current_code)
        cancellation = [finding for finding in findings if finding.rule_id == "CG-033"]
        safe_lines = {
            h.lineno for h in ast.walk(ast.parse(current_code)) if isinstance(h, ast.ExceptHandler)
            and (h.type is None or ast.unparse(h.type) in {"BaseException", "builtins.BaseException"})
            and all(isinstance(stmt, ast.Pass) or isinstance(stmt, ast.Return)
                    and (stmt.value is None or isinstance(stmt.value, ast.Constant)) for stmt in h.body)
        } if cancellation else set()
        for finding in cancellation:
            if finding.lineno not in safe_lines:
                skipped.append(PatchSkip("CG-033", finding.function_name, original_line(finding),
                                         "Review manually to preserve cancellation cleanup."))
        cancellation = [f for f in cancellation if f.lineno in safe_lines]
        if cancellation:
            identifiers = {
                token.string for token in tokenize.generate_tokens(StringIO(current_code).readline)
                if token.type == tokenize.NAME
            }
            alias = "asyncio"
            has_import = any(
                isinstance(stmt, ast.Import) and any(
                    item.name == "asyncio" and item.asname is None for item in stmt.names
                )
                for stmt in ast.parse(current_code).body
            )
            if alias in identifiers and (not has_import or _binding_conflict(
                ast.parse(current_code), "asyncio", "asyncio"
            )):
                alias = "_cguard_asyncio"
                while alias in identifiers:
                    alias += "_"
            tree = MetadataWrapper(cst.parse_module(current_code)).visit(
                CancelledErrorReraiseTransformer({finding.lineno for finding in cancellation}, alias)
            )
            context = CodemodContext()
            AddImportsVisitor.add_needed_import(
                context, "asyncio", asname=None if alias == "asyncio" else alias,
            )
            candidate = AddImportsVisitor(context).transform_module(tree).code
            current_code = _verify_gate(
                candidate, current_code, "CG-033", {finding.function_name for finding in cancellation},
                {finding.lineno for finding in cancellation},
            )

    if "CG-035" in effective_rules:
        skipped.extend(
            PatchSkip("CG-035", f.function_name, original_line(f),
                      "Choose whether to await the coroutine here or manage its task lifetime.")
            for f in analyze(current_code) if f.rule_id == "CG-035"
        )

    if "CG-036" in effective_rules:
        skipped.extend(
            PatchSkip("CG-036", f.function_name, original_line(f),
                      "Choose between repeating the work and sharing one task result.")
            for f in analyze(current_code) if f.rule_id == "CG-036"
        )

    if "CG-037" in effective_rules:
        skipped.extend(
            PatchSkip("CG-037", f.function_name, original_line(f),
                      "Review loop ownership before replacing the nested runner with await.")
            for f in analyze(current_code) if f.rule_id == "CG-037"
        )

    modified = (current_code != source_code)
    diff = ""
    if modified:
        file_str = str(filepath) if filepath is not None else "file.py"
        try:
            p = Path(file_str).resolve(strict=False)
            try:
                rel_str = str(p.relative_to(Path.cwd().resolve()))
            except ValueError:
                rel_str = str(Path(file_str)).lstrip("/")
        except (ValueError, TypeError, OSError):
            rel_str = file_str.lstrip("/")
        diff = generate_unified_diff(
            source_code,
            current_code,
            filepath=file_str,
            fromfile=f"a/{rel_str}",
            tofile=f"b/{rel_str}",
        )

    if modified and filepath is not None and not dry_run and write_to_disk:
        atomic_write_text(Path(filepath), current_code, encoding=encoding, expected=source_code)

    return PatchResult(
        code=current_code,
        skipped=tuple(skipped),
        applied=tuple(applied),
        unified_diff=diff,
        modified=modified,
        filepath=str(filepath) if filepath is not None else None,
    )


def apply_all_fixes(
    source_code: str,
    rules: Optional[set[str]] = None,
    selected_rules: Optional[set[str]] = None,
) -> str:
    """Compatibility wrapper returning only the safely patched source code."""
    return apply_all_fixes_with_report(
        source_code,
        rules=rules,
        selected_rules=selected_rules,
        dry_run=True,
    ).code


def fix_file(
    file_path: Union[Path, str],
    rules: Optional[set[str]] = None,
    selected_rules: Optional[set[str]] = None,
    dry_run: bool = False,
    write_to_disk: bool = True,
) -> PatchResult:
    """Read file, apply fixes in-memory, generate diff, and optionally write back to disk."""
    path = Path(file_path)
    source_code, encoding = read_patch_source(path)
    if dry_run or not write_to_disk:
        # Preserve the normalized text contract used by cloud suggestion anchors.
        source_code = source_code.replace("\r\n", "\n").replace("\r", "\n")
    return apply_all_fixes_with_report(
        source_code=source_code,
        rules=rules,
        selected_rules=selected_rules,
        filepath=path,
        dry_run=dry_run,
        write_to_disk=write_to_disk,
        encoding=encoding,
    )


def apply_with_for_update_fix(source_code: str) -> str:
    """Parse source code, apply WithForUpdateTransformer, and return modified code."""
    return apply_all_fixes(source_code, rules={"CG-001"})


from concurrency_guard.patcher.diff_utils import (
    DiffGenerator,
    DiffResult,
    colorize_diff,
    generate_unified_diff,
    validate_patch_syntax,
)

__all__ = [
    "AsyncSleepTransformer",
    "DiffGenerator",
    "DiffResult",
    "DjangoFExpressionTransformer",
    "DjangoSelectForUpdateTransformer",
    "FileLockTransformer",
    "IdempotencyHeaderTransformer",
    "IntegrityErrorGuardTransformer",
    "PatchResult",
    "PatchSkip",
    "SharedStateLockTransformer",
    "TransactionOnCommitTransformer",
    "WithForUpdateTransformer",
    "apply_all_fixes",
    "apply_all_fixes_with_report",
    "apply_with_for_update_fix",
    "colorize_diff",
    "fix_file",
    "generate_unified_diff",
    "validate_patch_syntax",
]
