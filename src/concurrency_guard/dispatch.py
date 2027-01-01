"""Bounded path facts for dynamic asyncio calls, without executing application code."""
from __future__ import annotations

import ast
import logging
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Union, cast

from concurrency_guard.async_scope import _TRACKED, _member, qualified, scope_nodes, stable_names
from concurrency_guard.iterations import (
    cardinality,
    empty_builtin,
    guard_indices,
    integer,
    invalid_range,
    islice_bounds,
    iterator_name,
    literal_slice,
    repeats_fixed_writes,
    static_range,
    strict_mismatch,
)
from concurrency_guard.loop_summaries import accumulate, coupled, nested
from concurrency_guard.loop_values import (
    compare,
    counter_update,
    leading_control,
    number,
    scalar,
    triangle,
)
from concurrency_guard.runtime_keys import PREFIX, literal_key
from concurrency_guard.selector_values import field as selector_field
from concurrency_guard.selector_values import string_guard, truth_of

MAX_VALUES = 32
MAX_ITERATIONS = 524288
MAX_DISPATCH_STEPS = 4194304
MAX_ENTRIES = 256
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
    escaped: set[str] = field(default_factory=set)

    def copy(self) -> State:
        return State(self.values.copy(), self.excluded.copy(), {k: v.copy() for k, v in self.tables.items()}, self.reachable, self.escaped.copy())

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
    if isinstance(test, (ast.Name, ast.BinOp)) and (concrete := number(test, state.values)) is not None:
        state.reachable &= bool(concrete) == truth
        return
    if isinstance(test, ast.Call) and isinstance(test.func, ast.Attribute) and isinstance(test.func.value, ast.Name):
        owner = test.func.value.id
        if owner in state.values:
            state.values[owner] = string_guard(test, state.values[owner], truth)
            state.reachable &= bool(state.values[owner])
        return
    if isinstance(test, ast.Name) and test.id in state.values:
        possible = state.values[test.id]
        state.values[test.id] = frozenset(v for v in possible if truth_of(v) in {truth, None})
        state.reachable &= bool(state.values[test.id])
        return
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        narrow(test.operand, state, not truth)
        return
    if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.And) == truth:
        for part in test.values:
            narrow(part, state, truth)
        return
    if isinstance(test, ast.BoolOp):
        # Union facts across every reachable disjunct instead of keeping unconstrained state.
        branches: list[State] = []
        for part in test.values:
            branch = state.copy()
            narrow(part, branch, truth)
            if branch.reachable:
                branches.append(branch)
        if not branches:
            state.reachable = False
            return
        combined = branches[0]
        for other in branches[1:]:
            combined = merge(combined, other)
        state.values = combined.values
        state.excluded = combined.excluded
        state.tables = combined.tables
        state.escaped = combined.escaped
        state.reachable = combined.reachable
        return
    if (isinstance(test, ast.Compare) and 1 < len(test.ops) <= 8
            and all(isinstance(n, ast.Name) or number(n, state.values) is not None for n in [test.left, *test.comparators])):
        terms: list[ast.expr] = [ast.Compare(left=a, ops=[op], comparators=[b])
                 for a, op, b in zip([test.left, *test.comparators[:-1]], test.ops, test.comparators)]
        narrow(ast.BoolOp(op=ast.And(), values=terms), state, truth)
        return
    if not isinstance(test, ast.Compare) or len(test.ops) != 1:
        return
    result = compare(test, state.values)
    if result is not None:
        state.reachable &= result == truth
        return
    left, right, op = test.left, test.comparators[0], test.ops[0]
    if isinstance(right, ast.Name) and integer(left) is not None:
        reverse = {ast.Lt: ast.Gt, ast.Gt: ast.Lt, ast.LtE: ast.GtE, ast.GtE: ast.LtE}
        if type(op) in reverse:
            left, right, op = right, left, reverse[type(op)]()
    if isinstance(left, ast.Name) and isinstance(op, (ast.Lt, ast.LtE, ast.Gt, ast.GtE)):
        bound = integer(right)
        old = state.values.get(left.id, UNKNOWN)
        if bound is not None and old and all(v.startswith("scalar:") and v[7:].removeprefix("-").isdigit() for v in old):
            keep = set()
            for value in old:
                candidate = int(value[7:])
                matches = (candidate < bound if isinstance(op, ast.Lt) else candidate <= bound if isinstance(op, ast.LtE)
                           else candidate > bound if isinstance(op, ast.Gt) else candidate >= bound)
                if truth == matches:
                    keep.add(value)
            state.restrict(left.id, frozenset(keep), True)
    if isinstance(op, (ast.Is, ast.IsNot)):
        if isinstance(right, ast.Name):
            left, right = right, left
        if (isinstance(left, ast.Name) and isinstance(right, ast.Constant)
                and (right.value is None or type(right.value) is bool)):
            state.restrict(left.id, frozenset({"scalar:" + repr(right.value)}), truth == isinstance(op, ast.Is))
        return
    if isinstance(op, (ast.Eq, ast.NotEq)):
        if isinstance(right, ast.Name):
            left, right = right, left
        if isinstance(left, ast.Name) and integer(right) is not None:
            old = state.values.get(left.id, UNKNOWN)
            if old and all(v.startswith("scalar:") and v[7:].removeprefix("-").isdigit() for v in old):
                state.restrict(left.id, frozenset({f"scalar:{integer(right)}"}), truth == isinstance(op, ast.Eq))
        if isinstance(left, ast.Name) and isinstance(right, ast.Constant) and isinstance(right.value, str):
            state.restrict(left.id, frozenset({PREFIX + right.value}), truth == isinstance(op, ast.Eq))
    elif (isinstance(op, (ast.In, ast.NotIn)) and isinstance(left, ast.Name)
          and isinstance(right, (ast.List, ast.Tuple, ast.Set)) and len(right.elts) <= MAX_VALUES):
        old = state.values.get(left.id, UNKNOWN)
        if (old and all(v.startswith("scalar:") and v[7:].removeprefix("-").isdigit() for v in old)
                and all(integer(e) is not None for e in right.elts)):
            state.restrict(left.id, frozenset(f"scalar:{integer(e)}" for e in right.elts), truth == isinstance(op, ast.In))
            return
        items = [PREFIX + e.value for e in right.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)]
        if len(items) == len(right.elts):
            state.restrict(left.id, frozenset(items), truth == isinstance(op, ast.In))


def merge(a: State, b: State) -> State:
    if not a.reachable:
        return b
    if not b.reachable:
        return a
    result = State(escaped=a.escaped | b.escaped)
    for name in a.values.keys() | b.values.keys():
        result.values[name] = a.values.get(name, UNKNOWN) | b.values.get(name, UNKNOWN)
    for name in a.excluded.keys() & b.excluded.keys():
        result.excluded[name] = a.excluded[name] & b.excluded[name]
    for name in a.tables.keys() & b.tables.keys():
        left, right = a.tables[name], b.tables[name]
        if left.keys() == right.keys():
            result.tables[name] = {key: left[key] | right[key] for key in left}
    return result


@dataclass
class Analysis:
    function: Function
    names: dict[str, str]
    parents: dict[ast.AST, ast.AST]
    filename: str
    module: ast.Module
    graph: Any = None
    examples: dict[str, Any] = field(default_factory=dict)
    overrides: dict[str, str] = field(default_factory=dict)
    candidates: dict[ast.Call, Values] = field(default_factory=dict)
    observations: dict[ast.Call, Values] = field(default_factory=dict)
    states: int = 0
    iterations: int = 0
    max_iterations: int = MAX_ITERATIONS
    limited: bool = False
    depth: int = 0
    steps: int = 0
    review: bool = False
    sources: dict[str, ast.stmt] = field(default_factory=dict)
    evidence: dict[ast.Call, ast.stmt] = field(default_factory=dict)

    local_sites: dict[tuple[int, str, int | None], Values] = field(default_factory=dict, init=False)

    return_sites: dict[tuple[int, str, int | None], Values] = field(default_factory=dict, init=False)

    def __post_init__(self) -> None:
        for item in self.examples.get("returns", []):
            self.return_sites[item["line"], item["call"], item.get("column")] = self.samples(item["values"])
        for item in self.examples.get("locals", []):
            self.local_sites[item["line"], item["name"], item.get("column")] = self.samples(item["values"])

    def _literal_items(self, annotation: ast.expr) -> list[ast.expr] | None:
        """Extract Literal item expressions from Literal, Annotated[Literal, ...], or Optional/Union."""
        if (isinstance(annotation, ast.Subscript)
                and qualified(annotation.value, self.names) in {"typing.Annotated", "typing_extensions.Annotated"}):
            inner = annotation.slice.elts[0] if isinstance(annotation.slice, ast.Tuple) and annotation.slice.elts else annotation.slice
            return self._literal_items(inner)
        if isinstance(annotation, ast.BinOp) and isinstance(annotation.op, ast.BitOr):
            left = self._literal_items(annotation.left)
            right = self._literal_items(annotation.right)
            if left is not None and right is not None:
                combined = [*left, *right]
                return combined if len(combined) <= MAX_VALUES else None
            return None
        if isinstance(annotation, ast.Constant) and annotation.value is None:
            return [annotation]
        if isinstance(annotation, ast.Subscript):
            target = qualified(annotation.value, self.names)
            if target in {"typing.Literal", "typing_extensions.Literal"}:
                items = list(annotation.slice.elts) if isinstance(annotation.slice, ast.Tuple) else [annotation.slice]
                return items if len(items) <= MAX_VALUES else None
            if target in {"typing.Optional", "typing_extensions.Optional"}:
                inner_items = self._literal_items(annotation.slice)
                if inner_items is not None and len(inner_items) < MAX_VALUES:
                    return [*inner_items, ast.Constant(value=None)]
            if target in {"typing.Union", "typing_extensions.Union"} and isinstance(annotation.slice, ast.Tuple):
                collected: list[ast.expr] = []
                for elem in annotation.slice.elts:
                    part = self._literal_items(elem)
                    if part is None:
                        return None
                    collected.extend(part)
                return collected if len(collected) <= MAX_VALUES else None
        return None

    def seed(self) -> State:
        state = State()
        args = self.function.args
        for arg in [*args.args, *args.posonlyargs, *args.kwonlyargs]:
            samples = self.examples.get("parameters", {}).get(arg.arg)
            if samples:
                state.values[arg.arg] = self.samples(samples)
            elif self.review and arg.annotation is not None:
                items = self._literal_items(arg.annotation)
                if items is not None:
                    state.values[arg.arg] = frozenset().union(*(self.resolve(i, state) for i in items)) | UNKNOWN
        return state

    @staticmethod
    def samples(values: list[Any]) -> Values:
        return frozenset(PREFIX + x if isinstance(x, str) else "scalar:" + repr(x) for x in values)


    def limit(self) -> None:
        if not self.limited:
            logging.getLogger(__name__).warning(
                "Partial dispatch analysis at line %d: budget reached in %s (%d iterations, %d steps)",
                self.function.lineno, self.function.name, self.iterations, self.steps,
            )
            self.limited = True

    def resolve(self, expr: ast.expr, state: State) -> Values:
        if self.limited or not state.reachable:
            return UNKNOWN
        self.steps += 1
        if self.steps > MAX_DISPATCH_STEPS:
            self.limit()
            return UNKNOWN
        result = self._resolve(expr, state)
        if len(result) > MAX_VALUES:
            self.limit()
            return UNKNOWN
        return result

    def _resolve(self, expr: ast.expr, state: State) -> Values:
        if self.examples:
            sample = self.example(expr)
            if sample is not None:
                return sample
        if (self.review and self.examples and isinstance(expr, ast.Call)
                and qualified(expr.func, self.names) in {"int", "builtins.int"}
                and len(expr.args) == 1 and not expr.keywords):
            numeric_choices = self.resolve(expr.args[0], state)
            if scalar(numeric_choices) is not None:
                return numeric_choices
            if len(numeric_choices) == 1:
                numeric_text = next(iter(numeric_choices))
                if numeric_text.startswith(PREFIX):
                    digits = numeric_text[len(PREFIX):].strip()
                    if len(digits) <= 128 and digits.isascii() and (digits[1:] if digits.startswith(("+", "-")) else digits).isdecimal():
                        return self.samples([int(digits)])
            return UNKNOWN
        if isinstance(expr, ast.Name) and expr.id in state.values:
            return state.values[expr.id]
        if self.review and isinstance(expr, ast.Attribute) and expr.attr == "value" and isinstance(expr.value, ast.Attribute):
            expr = expr.value
        if self.review and isinstance(expr, ast.Attribute) and isinstance(expr.value, ast.Name):
            for cls in self.module.body:
                if (isinstance(cls, ast.ClassDef) and cls.name == expr.value.id
                        and any(qualified(base, self.names) in {"enum.Enum", "enum.StrEnum", "enum.IntEnum"} for base in cls.bases)):
                    for item in cls.body:
                        if (isinstance(item, ast.Assign) and len(item.targets) == 1
                                and isinstance(item.targets[0], ast.Name) and item.targets[0].id == expr.attr
                                and isinstance(item.value, ast.Constant)):
                            if isinstance(item.value.value, str):
                                return frozenset({PREFIX + item.value.value})
                            if type(item.value.value) is int:
                                return frozenset({f"scalar:{item.value.value}"})
        if isinstance(expr, (ast.BinOp, ast.UnaryOp)) and (computed := number(expr, state.values)) is not None:
            return self.samples([computed])
        if isinstance(expr, ast.Constant) and not isinstance(expr.value, str):
            if isinstance(expr.value, int) and expr.value.bit_length() > 512:
                return UNKNOWN
            return frozenset({"scalar:" + repr(expr.value)}) if isinstance(expr.value, (int, float, bool, type(None))) else UNKNOWN
        if isinstance(expr, ast.IfExp):
            yes, no = state.copy(), state.copy()
            narrow(expr.test, yes, True)
            narrow(expr.test, no, False)
            return ((self.resolve(expr.body, yes) if yes.reachable else frozenset())
                    | (self.resolve(expr.orelse, no) if no.reachable else frozenset()))
        if isinstance(expr, ast.Subscript):
            if isinstance(expr.slice, ast.Slice):
                bounds = literal_slice(expr.slice)
                if bounds is not None:
                    return frozenset(PREFIX + raw[len(PREFIX):][bounds] if raw.startswith(PREFIX) else ""
                                     for raw in self.resolve(expr.value, state))
            call = expr.value
            if (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
                    and not call.keywords and (
                        call.func.attr in {"split", "rsplit"} and len(call.args) <= 2
                        or call.func.attr in {"partition", "rpartition"} and len(call.args) == 1
                    )):
                whitespace = not call.args or (
                    isinstance(call.args[0], ast.Constant) and call.args[0].value is None
                )
                delimiter = None if whitespace else literal_key(call.args[0], self.names)
                index = number(expr.slice, state.values)
                limit = integer(call.args[1]) if len(call.args) == 2 else -1
                if (whitespace or delimiter) and index is not None and limit is not None and -1 <= limit <= 128:
                    return frozenset(selector_field(v, call.func.attr, delimiter, index, limit)
                                     for v in self.resolve(call.func.value, state))
            if (self.review and isinstance(expr.value, (ast.List, ast.Tuple)) and isinstance(expr.slice, ast.Name)
                    and self.resolve(expr.slice, state) == UNKNOWN and len(expr.value.elts) <= MAX_VALUES
                    and not any(isinstance(i, ast.Starred) for i in expr.value.elts)):
                return frozenset().union(*(self.resolve(i, state) for i in expr.value.elts))
            if (isinstance(expr.value, (ast.List, ast.Tuple))
                    and (isinstance(expr.slice, (ast.Name, ast.IfExp, ast.UnaryOp, ast.BinOp))
                         or self.review and self.examples and isinstance(expr.slice, (ast.Call, ast.Await)))
                    and not any(isinstance(i, ast.Starred) for i in expr.value.elts)):
                options = self.resolve(expr.slice, state)
                if options != UNKNOWN:
                    choices = []
                    items = expr.value.elts
                    for option in sorted(options):
                        if option in {"scalar:True", "scalar:False"}:
                            index = int(option == "scalar:True")
                        elif option.startswith("scalar:") and option[7:].lstrip("-").isdigit():
                            index = int(option[7:])
                        else:
                            choices.append(UNKNOWN)
                            continue
                        if -len(items) <= index < len(items):
                            choices.append(self.resolve(items[index], state))
                        else:
                            choices.append(UNKNOWN)
                    return frozenset().union(*choices) if choices else UNKNOWN
            entries = self.table(expr.value, state)
            if entries is not None:
                return self.lookup(entries, expr.slice, state)
        if isinstance(expr, ast.Call):
            if (isinstance(expr.func, ast.Attribute) and expr.func.attr == "replace"
                    and len(expr.args) in {2, 3} and not expr.keywords):
                old = literal_key(expr.args[0], self.names)
                new = literal_key(expr.args[1], self.names)
                times = integer(expr.args[2]) if len(expr.args) == 3 else -1
                if old is not None and new is not None and times is not None and -1 <= times <= 128:
                    updated = set()
                    for option in self.resolve(expr.func.value, state):
                        if option.startswith(PREFIX):
                            replaced = option[len(PREFIX):].replace(old, new, times)
                            updated.add(PREFIX + replaced if len(replaced) <= 128 else "")
                        else:
                            updated.add("")
                    return frozenset(updated)
            if (isinstance(expr.func, ast.Attribute) and len(expr.args) == 1 and not expr.keywords
                    and expr.func.attr in {"removeprefix", "removesuffix"}):
                fragment = literal_key(expr.args[0], self.names)
                if fragment is not None:
                    trim = str.removeprefix if expr.func.attr == "removeprefix" else str.removesuffix
                    return frozenset(PREFIX + trim(text[len(PREFIX):], fragment) if text.startswith(PREFIX) else ""
                                     for text in self.resolve(expr.func.value, state))
            if (isinstance(expr.func, ast.Attribute) and not expr.keywords
                    and expr.func.attr in {"strip", "lstrip", "rstrip"} and len(expr.args) <= 1):
                chars = literal_key(expr.args[0], self.names) if expr.args else None
                if expr.args and chars is None:
                    return UNKNOWN
                trim_side = {"strip": str.strip, "lstrip": str.lstrip, "rstrip": str.rstrip}[expr.func.attr]
                return frozenset(PREFIX + trim_side(raw[len(PREFIX):], chars) if raw.startswith(PREFIX) else ""
                                 for raw in self.resolve(expr.func.value, state))
            if (isinstance(expr.func, ast.Attribute) and not expr.args and not expr.keywords
                    and expr.func.attr in {"lower", "upper", "casefold"}):
                inputs = self.resolve(expr.func.value, state)
                normalized: set[str] = set()
                for raw_text in inputs:
                    if not raw_text.startswith(PREFIX):
                        normalized.add("")
                        continue
                    source_text = raw_text[len(PREFIX):]
                    if expr.func.attr == "lower":
                        cleaned = source_text.lower()
                    elif expr.func.attr == "upper":
                        cleaned = source_text.upper()
                    else:
                        cleaned = source_text.casefold()
                    normalized.add(PREFIX + cleaned if len(cleaned) <= 128 else "")
                return frozenset(normalized)
            if (qualified(expr.func, self.names) == "functools.partial" and len(expr.args) == 2
                    and not expr.keywords and not any(isinstance(arg, ast.Starred) for arg in expr.args)):
                bound = self.resolve(expr.args[0], state)
                if bound <= RUNNERS - {"asyncio.loop.run_forever"}:
                    return bound
            if isinstance(expr.func, (ast.Name, ast.Attribute)):
                forwarded = self.forward(expr, state)
                if forwarded is not None:
                    return forwarded
            if (isinstance(expr.func, ast.Attribute) and expr.func.attr == "get"
                    and not expr.keywords and len(expr.args) in {1, 2}
                    and not any(isinstance(a, ast.Starred) for a in expr.args)):
                entries = self.table(expr.func.value, state)
                if entries is not None:
                    default = expr.args[1] if len(expr.args) == 2 else None
                    return self.lookup(entries, expr.args[0], state, default)
            if (qualified(expr.func, self.names) in {"getattr", "builtins.getattr"}
                    and len(expr.args) in {2, 3} and not expr.keywords
                    and not any(isinstance(a, ast.Starred) for a in expr.args)):
                owner = qualified(expr.args[0], self.names)
                if owner == "asyncio" or owner.startswith("asyncio."):
                    keys = self.resolve(expr.args[1], state)
                    members = {_member(owner, k[len(PREFIX):]) if k.startswith(PREFIX)
                               and k[len(PREFIX):].isidentifier() else "" for k in keys}
                    return frozenset(member if member in _TRACKED else "" for member in members)
        if isinstance(expr, (ast.JoinedStr, ast.BinOp)):
            referenced = {n.id for n in ast.walk(expr) if isinstance(n, ast.Name) and n.id in state.values}
            if len(referenced) == 1:
                selector = next(iter(referenced))
                fragments: set[str] = set()
                for value in state.values[selector]:
                    text = literal_key(expr, {**self.names, selector: value})
                    fragments.add(PREFIX + text if text is not None else "")
                return frozenset(fragments)
        literal = literal_key(expr, self.names)
        if literal is not None:
            return frozenset({PREFIX + literal})
        value = qualified(expr, self.names)
        return frozenset({value}) if value in _TRACKED else UNKNOWN

    def table(self, node: ast.expr, state: State) -> dict[str, Values] | None:
        if isinstance(node, ast.Name):
            saved = state.tables.get(node.id)
            if saved is not None and node.id in state.escaped:
                return {key: values | UNKNOWN for key, values in saved.items()}
            return saved
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
            left, right = self.table(node.left, state), self.table(node.right, state)
            if left is not None and right is not None and len(left.keys() | right.keys()) <= MAX_ENTRIES:
                return {**left, **right}
            return None
        if (isinstance(node, ast.Call)
                and qualified(node.func, self.names) in {"dict.fromkeys", "builtins.dict.fromkeys"}
                and len(node.args) in {1, 2} and not node.keywords
                and isinstance(node.args[0], (ast.Tuple, ast.List, ast.Set))
                and not any(isinstance(elem, ast.Starred) for elem in node.args[0].elts)
                and len(node.args[0].elts) <= MAX_ENTRIES):
            mapped = self.resolve(node.args[1], state) if len(node.args) == 2 else frozenset({"scalar:None"})
            fromkeys_entries: dict[str, Values] = {}
            for key_expr in node.args[0].elts:
                labels = self.resolve(key_expr, state)
                if len(labels) != 1 or not next(iter(labels)).startswith(PREFIX):
                    return None
                fromkeys_entries[next(iter(labels))] = mapped
            return fromkeys_entries
        if not isinstance(node, ast.Dict):
            return None
        if len(node.keys) > MAX_ENTRIES:
            self.limit()
            return None
        entries: dict[str, Values] = {}
        for key, value in zip(node.keys, node.values):
            if key is None:
                expansion = self.table(value, state)
                if expansion is None or len(expansion.keys() | entries.keys()) > MAX_ENTRIES:
                    return None
                entries.update(expansion)
                continue
            labels = self.resolve(key, state)
            if len(labels) != 1 or not next(iter(labels)).startswith(PREFIX):
                return None
            entries[next(iter(labels))] = self.resolve(value, state)
            if len(entries) > MAX_ENTRIES:
                self.limit()
                return None
        return entries

    def lookup(self, entries: dict[str, Values], key: ast.expr, state: State,
               default: ast.expr | None = None) -> Values:
        keys = self.resolve(key, state)
        excluded = state.excluded.get(key.id, set()) if isinstance(key, ast.Name) else set()
        matches = [v for k, v in entries.items() if k not in excluded and (k in keys or "" in keys)]
        if default is not None and ("" in keys or keys - entries.keys()):
            matches.append(self.resolve(default, state))
        return frozenset().union(*matches) if matches else UNKNOWN

    def span(self, expr: ast.expr, state: State) -> range | None:
        fixed = static_range(expr, self.names)
        if fixed is not None:
            return fixed
        if (not isinstance(expr, ast.Call) or not isinstance(expr.func, ast.Name)
                or qualified(expr.func, self.names) not in {"range", "builtins.range"}
                or expr.keywords or not 1 <= len(expr.args) <= 3):
            return None
        bounds: list[int] = []
        for arg in expr.args:
            value = number(arg, state.values)
            if value is None and self.review and self.examples:
                example = self.resolve(arg, state)
                if example:
                    value = scalar(example)
            if value is None:
                return None
            bounds.append(value)
        if len(bounds) == 3 and bounds[2] == 0:
            return None
        return range(*bounds)

    def product_rows(self, stmt: ast.For, call: ast.Call, state: State) -> Iterable[dict[str, Values]] | None:
        if (not isinstance(stmt.target, (ast.List, ast.Tuple)) or not 1 <= len(call.args) <= 8
                or any(isinstance(n, (ast.Break, ast.Continue)) for n in ast.walk(stmt))):
            return None
        slots = [n.id for n in stmt.target.elts if isinstance(n, ast.Name)]
        repeat = 1
        if call.keywords:
            if len(call.keywords) != 1 or call.keywords[0].arg != "repeat":
                return None
            times = integer(call.keywords[0].value)
            if times is None or not 1 <= times <= 8:
                return None
            repeat = times
        if len(slots) != len(stmt.target.elts) or len(slots) != len(call.args) * repeat or len(slots) > 8:
            return None
        pools: list[range | list[Values]] = []
        for arg in call.args:
            span = self.span(arg, state)
            if span is not None:
                pools.append(span)
            elif (isinstance(arg, (ast.Tuple, ast.List)) and len(arg.elts) <= self.max_iterations
                  and all(isinstance(v, (ast.Name, ast.Constant, ast.Attribute)) for v in arg.elts)):
                pools.append([self.resolve(v, state) for v in arg.elts])
            else:
                return None
        pools *= repeat
        if any(not pool for pool in pools):
            return []
        size = 1
        for pool in pools:
            if pool[self.max_iterations:]:
                self.limit()
                return []
            size *= len(pool)
        if size > self.max_iterations - self.iterations:
            self.limit()
            return []

        def stream() -> Iterable[dict[str, Values]]:
            for position in range(size):
                digits = []
                for pool in reversed(pools):
                    position, offset = divmod(position, len(pool))
                    value = pool[offset]
                    digits.append(self.samples([value]) if isinstance(value, int) else value)
                yield dict(zip(slots, reversed(digits)))

        return stream()

    def pool(self, source: ast.expr, state: State, depth: int = 0) -> range | list[Values] | None:
        if depth > 8:
            return None
        if isinstance(source, ast.Subscript) and isinstance(source.slice, ast.Slice):
            bounds = literal_slice(source.slice)
            base = self.pool(source.value, state, depth + 1)
            return base[bounds] if bounds is not None and base is not None else None
        if (isinstance(source, ast.Constant) and isinstance(source.value, (str, bytes))
                and len(source.value) <= self.max_iterations):
            return [self.samples([char]) for char in source.value]
        span = self.span(source, state)
        if span is not None:
            return span
        if (isinstance(source, (ast.List, ast.Tuple)) and len(source.elts) <= self.max_iterations
                and not any(isinstance(n, ast.Starred) for n in source.elts)):
            return [self.resolve(n, state) for n in source.elts]
        return None

    def pool_values(self, pool: range | list[Values]) -> Iterable[Values]:
        for item in pool:
            yield self.samples([item]) if isinstance(item, int) else item

    def adapter_rows(self, stmt: ast.For, source: ast.Call, state: State) -> Iterable[dict[str, Values]] | None:
        api = iterator_name(source, self.names)
        args = source.args
        if source.keywords or any(isinstance(n, (ast.Break, ast.Continue)) for n in ast.walk(stmt)):
            return None
        if (api == "itertools.pairwise" and len(args) == 1 and isinstance(stmt.target, (ast.List, ast.Tuple))
                and len(stmt.target.elts) == 2 and all(isinstance(e, ast.Name) for e in stmt.target.elts)):
            pool = self.pool(args[0], state)
            if pool is not None:
                first, second = (e.id for e in stmt.target.elts if isinstance(e, ast.Name))
                return ({first: a, second: b} for a, b in zip(self.pool_values(pool), self.pool_values(pool[1:])))
        if not isinstance(stmt.target, ast.Name):
            return None
        slot = stmt.target.id
        if api == "itertools.compress" and len(args) == 2:
            data = self.pool(args[0], state)
            mask = self.pool(args[1], state)
            if data is None or mask is None:
                return None
            # Count rejected rows too. A huge mask must not bypass the work budget.
            remaining = self.max_iterations - self.iterations
            if data[remaining:] and mask[remaining:]:
                self.limit()
                return None
            selected = []
            for item, bits in zip(self.pool_values(data), self.pool_values(mask)):
                choices = {truth_of(bit) for bit in bits}
                if choices == {True}:
                    selected.append({slot: item})
                elif choices == {False}:
                    self.iterations += 1
                else:
                    return None
            return selected
        if api == "itertools.repeat" and len(args) == 2 and not any(isinstance(a, ast.Starred) for a in args):
            count = number(args[1], state.values)
            if count is not None:
                repeated = self.resolve(args[0], state)
                return ({slot: repeated} for _ in range(count))
        if (api == "itertools.chain.from_iterable" and len(args) == 1
                and isinstance(args[0], (ast.Tuple, ast.List))):
            args = args[0].elts
            api = "itertools.chain"
        if api == "itertools.chain" and len(args) <= 32:
            groups: list[range | list[Values]] = []
            for arg in args:
                part = self.pool(arg, state)
                if part is None:
                    return None
                groups.append(part)
            return ({slot: item} for group in groups for item in self.pool_values(group))
        if api == "itertools.islice":
            bounds = islice_bounds(args)
            if bounds is not None:
                pool = self.pool(args[0], state)
                if pool is not None:
                    return ({slot: item} for item in self.pool_values(pool[bounds]))
        return None

    def rows(self, stmt: ast.For, state: State) -> Iterable[dict[str, Values]] | None:
        source = stmt.iter
        if (isinstance(source, ast.Call) and isinstance(source.func, ast.Name)
                and qualified(source.func, self.names) in {"zip", "builtins.zip"}
                and len(source.keywords) == 1 and source.keywords[0].arg == "strict"
                and isinstance(source.keywords[0].value, ast.Constant)):
            strict = source.keywords[0].value.value
            sizes = {cardinality(arg, self.names) for arg in source.args}
            if strict is False or (strict is True and None not in sizes and len(sizes) == 1):
                source = ast.Call(func=source.func, args=source.args, keywords=[])
        if isinstance(source, ast.Call) and iterator_name(source, self.names) in {
            "itertools.islice", "itertools.pairwise", "itertools.repeat", "itertools.chain", "itertools.compress",
            "itertools.chain.from_iterable",
        }:
            return self.adapter_rows(stmt, source, state)
        if isinstance(source, ast.Call) and qualified(source.func, self.names) == "itertools.product":
            root = source.func.value if isinstance(source.func, ast.Attribute) else source.func
            if isinstance(root, ast.Name) and self.names.get(root.id):
                return self.product_rows(stmt, source, state)
        if (isinstance(source, ast.Call) and isinstance(source.func, ast.Name)
                and qualified(source.func, self.names) in {"enumerate", "builtins.enumerate"}
                and len(source.keywords) == len(source.args) == 1 and source.keywords[0].arg == "start"):
            source = ast.Call(func=source.func, args=[*source.args, source.keywords[0].value], keywords=[])
        if isinstance(source, ast.Call) and not source.keywords and isinstance(source.func, ast.Name):
            api = qualified(source.func, self.names)
            if api in {"enumerate", "builtins.enumerate", "zip", "builtins.zip", "reversed", "builtins.reversed"}:
                if any(isinstance(n, (ast.Break, ast.Continue, ast.Starred)) for n in ast.walk(stmt)):
                    return None
                if (api in {"zip", "builtins.zip"} and isinstance(stmt.target, (ast.List, ast.Tuple))
                        and 1 <= len(source.args) == len(stmt.target.elts) <= 8
                        and all(isinstance(e, ast.Name) for e in stmt.target.elts)):
                    targets = [e.id for e in stmt.target.elts if isinstance(e, ast.Name)]
                    streams = []
                    for arg in source.args:
                        part = self.pool(arg, state)
                        if part is None:
                            return None
                        streams.append(self.pool_values(part))
                    return (dict(zip(targets, row)) for row in zip(*streams))
                if (isinstance(stmt.target, (ast.List, ast.Tuple)) and len(stmt.target.elts) == 2
                        and isinstance(stmt.target.elts[0], ast.Name) and isinstance(stmt.target.elts[1], ast.Name)):
                    left, right = stmt.target.elts[0].id, stmt.target.elts[1].id
                    if api in {"enumerate", "builtins.enumerate"} and len(source.args) in {1, 2}:
                        pool = self.pool(source.args[0], state)
                        start = number(source.args[1], state.values) if len(source.args) == 2 else 0
                        if pool is not None and start is not None:
                            return ({left: self.samples([i]), right: item}
                                    for i, item in enumerate(self.pool_values(pool), start))
                if (api in {"reversed", "builtins.reversed"} and len(source.args) == 1
                        and isinstance(stmt.target, ast.Name)):
                    reverse_pool = self.pool(source.args[0], state)
                    if reverse_pool is not None:
                        reverse_slot = stmt.target.id
                        return ({reverse_slot: item} for item in self.pool_values(reverse_pool[::-1]))
        if (isinstance(source, ast.Subscript) and isinstance(stmt.target, ast.Name)
                and not any(isinstance(n, (ast.Break, ast.Continue)) for n in ast.walk(stmt))):
            sliced = self.pool(source, state)
            if isinstance(sliced, list):
                target = stmt.target.id
                return ({target: item} for item in sliced)
        sequence = self.span(stmt.iter, state)
        if sequence is not None and isinstance(stmt.target, ast.Name):
            summary = triangle(stmt, sequence, self.names)
            if summary is not None:
                inner, last, write = summary
                for slot_name, final in ((stmt.target.id, sequence[-1]), (inner, last)):
                    self.forget(state, slot_name)
                    state.values[slot_name] = self.samples([final])
                if write is not None:
                    self.block([write], state)
                return []
            counter = counter_update(stmt, sequence, state.values)
            if counter is not None:
                name, total = counter
                self.forget(state, name)
                state.values[name] = self.samples([total])
                self.sources[name] = stmt.body[0]
                self.forget(state, stmt.target.id)
                state.values[stmt.target.id] = self.samples([sequence[-1]])
                return []
            updates = (accumulate(stmt, sequence, state.values) or coupled(stmt, sequence, state.values)
                       or nested(stmt, sequence, state.values, self.names))
            if updates is not None:
                for binding, amount in updates.items():
                    self.forget(state, binding)
                    state.values[binding] = self.samples([amount])
                    self.sources[binding] = stmt.body[0]
                return []
        if (sequence is not None and isinstance(stmt.target, ast.Name)
                and repeats_fixed_writes(stmt.body, self.names)):
            if sequence == range(0):
                return []
            return [{stmt.target.id: frozenset({f"scalar:{sequence[-1]}"})}]
        if sequence is not None and isinstance(stmt.target, ast.Name):
            # Guard summaries visit representative indices in execution order.
            indices = guard_indices(stmt, sequence, self.names)
            if indices is not None:
                return [{stmt.target.id: self.samples([index])} for index in indices]
            if leading_control(stmt) is None and sequence[self.max_iterations - self.iterations:] != range(0):
                self.limit()
                return []
            if leading_control(stmt) is not None or not any(
                isinstance(n, (ast.Break, ast.Continue)) for n in ast.walk(stmt)
            ):
                slot = stmt.target.id
                return ({slot: self.samples([i])} for i in sequence)
            return None
        if (isinstance(stmt.iter, ast.Constant) and isinstance(stmt.target, ast.Name)
                and isinstance(stmt.iter.value, (str, bytes))
                and not any(isinstance(n, (ast.Break, ast.Continue)) for n in ast.walk(stmt))):
            text_slot = stmt.target.id
            return ({text_slot: self.samples([char])} for char in stmt.iter.value)
        if not isinstance(stmt.iter, (ast.Tuple, ast.List)) or len(stmt.iter.elts) > self.max_iterations:
            return None
        if any(isinstance(n, (ast.Break, ast.Continue, ast.Starred)) for n in ast.walk(stmt)):
            return None
        if isinstance(stmt.target, ast.Name):
            return [{stmt.target.id: self.resolve(item, state)} for item in stmt.iter.elts]
        if not isinstance(stmt.target, (ast.List, ast.Tuple)):
            return None
        slots = [t.id for t in stmt.target.elts if isinstance(t, ast.Name)]
        if len(slots) != len(stmt.target.elts):
            return None
        rows = []
        for row in stmt.iter.elts:
            if not isinstance(row, (ast.List, ast.Tuple)) or len(row.elts) != len(slots):
                return None
            rows.append({name: self.resolve(value, state) for name, value in zip(slots, row.elts)})
        return rows

    def iterate(self, stmt: ast.For, rows: Iterable[dict[str, Values]], state: State) -> State:
        control = leading_control(stmt) if self.span(stmt.iter, state) is not None else None
        split = stmt.body.index(control) if control else 0
        prefix = stmt.body[:split]
        body = stmt.body[split + 1:] if control else stmt.body
        for row in rows:
            if self.iterations >= self.max_iterations:
                self.limit()
                break
            self.iterations += 1
            for key, value in row.items():
                self.forget(state, key)
                state.values[key] = value
            if prefix:
                state = self.block(prefix, state)
                if self.limited:
                    break
            if control is not None and isinstance(control.test, ast.Compare) and compare(control.test, state.values):
                if isinstance(control.body[0], ast.Break):
                    return state
                continue
            state = self.block(body, state)
            if not state.reachable or self.limited:
                break
        if self.limited:
            # A prefix of a loop cannot establish agreement across all iterations.
            for site in ast.walk(stmt):
                if isinstance(site, ast.Call):
                    self.overrides.pop(f"@{id(site.func)}", None)
                    self.candidates.pop(site, None)
            return state
        return self.block(stmt.orelse, state)

    def block(self, body: list[ast.stmt], state: State) -> State:
        for stmt in body:
            self.steps += 1
            if self.steps > MAX_DISPATCH_STEPS:
                self.limit()
            if not state.reachable or self.limited:
                break
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                if stmt.name in state.values:
                    self.forget(state, stmt.name)
                continue
            if isinstance(stmt, (ast.Import, ast.ImportFrom)):
                for imported in stmt.names:
                    local = imported.asname or imported.name.partition(".")[0]
                    if local in state.values:
                        self.forget(state, local)
                continue
            if isinstance(stmt, getattr(ast, "Match", ())):
                match = cast(Any, stmt)
                subject = match.subject
                remaining = state.copy()
                combined = State(reachable=False)
                for clause in match.cases:
                    self.states += 1
                    if self.states > MAX_STATES:
                        self.limit()
                        break
                    arm = remaining.copy()
                    for pattern in ast.walk(clause.pattern):
                        capture = getattr(pattern, "name", None) or getattr(pattern, "rest", None)
                        if capture:
                            self.forget(arm, capture)
                    patterns = getattr(clause.pattern, "patterns", [clause.pattern])
                    labels = [PREFIX + pat.value.value for pat in patterns
                              if type(pat).__name__ == "MatchValue" and isinstance(pat.value, ast.Constant)
                              and isinstance(pat.value.value, str)]
                    if isinstance(subject, ast.Name) and len(labels) == len(patterns) and labels:
                        arm.restrict(subject.id, frozenset(labels), True)
                        if clause.guard is None:
                            remaining.restrict(subject.id, frozenset(labels), False)
                    elif (type(clause.pattern).__name__ == "MatchAs" and clause.pattern.pattern is None
                          and clause.guard is None):
                        remaining.reachable = False
                    if clause.guard:
                        narrow(clause.guard, arm, True)
                    combined = merge(combined, self.block(clause.body, arm))
                state = merge(combined, remaining)
                continue
            if isinstance(stmt, ast.If):
                self.inspect(stmt.test, state)
                yes, no = state.copy(), state.copy()
                narrow(stmt.test, yes, True)
                narrow(stmt.test, no, False)
                if yes.reachable and no.reachable:
                    self.states += 2
                    if self.states > MAX_STATES:
                        self.limit()
                        break
                state = merge(self.block(stmt.body, yes), self.block(stmt.orelse, no))
                if any(len(v) > MAX_VALUES for v in state.values.values()):
                    self.limit()
                continue
            if isinstance(stmt, (ast.With, ast.AsyncWith)):
                self.inspect(stmt, state)
                for item in stmt.items:
                    if isinstance(item.optional_vars, ast.Name):
                        self.forget(state, item.optional_vars.id)
                state = self.block(stmt.body, state)
                continue
            if isinstance(stmt, (ast.Try, getattr(ast, "TryStar", ast.Try))):
                self.invalidate_writes(stmt, state)
                attempt = cast(ast.Try, stmt)
                self.block(attempt.body, state.copy())
                for handler in attempt.handlers:
                    if handler.name:
                        self.forget(state, handler.name)
                    if handler.type is not None:
                        types = handler.type.elts if isinstance(handler.type, ast.Tuple) else [handler.type]
                        for exception in types:
                            if self.resolve(exception, state) == {"asyncio.CancelledError"}:
                                self.overrides[f"@{id(exception)}"] = "asyncio.CancelledError"
                    self.block(handler.body, state.copy())
                self.block(attempt.orelse, state.copy())
                if attempt.finalbody:
                    state = self.block(attempt.finalbody, state)
                continue
            if isinstance(stmt, ast.For) and invalid_range(stmt, self.names):
                state.reachable = False
                break
            if isinstance(stmt, ast.For) and strict_mismatch(stmt, self.names):
                if not empty_builtin(stmt.iter, self.names):
                    self.invalidate_writes(stmt, state)
                    self.block(stmt.body, state.copy())
                state.reachable = False
                break
            if isinstance(stmt, ast.For) and (empty_builtin(stmt.iter, self.names) or (
                    isinstance(stmt.iter, ast.Dict) and not stmt.iter.keys)):
                state = self.block(stmt.orelse, state)
                continue
            if isinstance(stmt, ast.For):
                rows = self.rows(stmt, state)
                if rows is not None:
                    state = self.iterate(stmt, rows, state)
                    continue
            if isinstance(stmt, (ast.For, ast.AsyncFor, ast.While)):
                if isinstance(stmt, ast.While) and isinstance(stmt.test, ast.Constant) and not stmt.test.value:
                    state = self.block(stmt.orelse, state)
                    continue
                self.invalidate_writes(stmt, state)
                inner = state.copy()
                if isinstance(stmt, ast.While):
                    narrow(stmt.test, inner, True)
                self.block(stmt.body, inner)
                self.block(stmt.orelse, state.copy())
                continue
            if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
                self.mutate(stmt.value, state)
            if isinstance(stmt, ast.Delete):
                for deleted in stmt.targets:
                    if isinstance(deleted, ast.Subscript) and isinstance(deleted.value, ast.Name):
                        owner = deleted.value.id
                        if owner in state.tables:
                            label = self.label(deleted.slice, state)
                            if label is None or label not in state.tables[owner]:
                                state.tables.pop(owner)
                            else:
                                del state.tables[owner][label]
            if (isinstance(stmt, ast.AugAssign) and isinstance(stmt.op, ast.BitOr)
                    and isinstance(stmt.target, ast.Name) and stmt.target.id in state.tables):
                name = stmt.target.id
                patch = self.table(stmt.value, state)
                if patch is not None and len(state.tables[name].keys() | patch.keys()) <= MAX_ENTRIES:
                    state.tables[name].update(patch)
                else:
                    self.forget(state, name)
                continue
            if isinstance(stmt, ast.AugAssign) and isinstance(stmt.target, ast.Name):
                update = ast.BinOp(left=stmt.target, op=stmt.op, right=stmt.value)
                updated = number(update, state.values)
                if updated is not None:
                    self.forget(state, stmt.target.id)
                    state.values[stmt.target.id] = self.samples([updated])
                    self.sources[stmt.target.id] = stmt
                    continue
            if isinstance(stmt, (ast.AugAssign, ast.Delete)):
                for child in ast.walk(stmt):
                    if isinstance(child, ast.Name) and isinstance(child.ctx, (ast.Store, ast.Del)):
                        self.forget(state, child.id)
            self.inspect(stmt, state)
            if (isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.NamedExpr)
                    and isinstance(stmt.value.target, ast.Name)):
                state.values[stmt.value.target.id] = self.resolve(stmt.value.value, state)
            if isinstance(stmt, (ast.Assign, ast.AnnAssign)) and stmt.value is not None:
                if (isinstance(stmt, ast.Assign) and len(stmt.targets) == 1
                        and isinstance(stmt.targets[0], (ast.Tuple, ast.List))
                        and isinstance(stmt.value, (ast.Tuple, ast.List))
                        and len(stmt.targets[0].elts) == len(stmt.value.elts) <= MAX_VALUES
                        and all(isinstance(t, ast.Name) for t in stmt.targets[0].elts)
                        and all(isinstance(v, (ast.Name, ast.Constant)) for v in stmt.value.elts)):
                    snapshot = [self.resolve(v, state) for v in stmt.value.elts]
                    for dest, binding in zip(stmt.targets[0].elts, snapshot):
                        if isinstance(dest, ast.Name):
                            self.forget(state, dest.id)
                            state.values[dest.id] = binding
                            self.sources[dest.id] = stmt
                    continue
                result = self.resolve(stmt.value, state)
                targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
                for slot in targets:
                    if isinstance(slot, ast.Name):
                        state.values[slot.id] = result
                        self.sources[slot.id] = stmt
                        state.excluded.pop(slot.id, None)
                        state.tables.pop(slot.id, None)
                        state.escaped.discard(slot.id)
                        if (
                            len(targets) == 1
                            and isinstance(stmt.value, (ast.Dict, ast.Call, ast.BinOp))
                            and self.local_table(slot.id)
                        ):
                            table = self.table(stmt.value, state)
                            if table is not None:
                                state.tables[slot.id] = table
                    elif isinstance(slot, (ast.List, ast.Tuple)):
                        for name_node in ast.walk(slot):
                            if isinstance(name_node, ast.Name) and isinstance(name_node.ctx, ast.Store):
                                self.forget(state, name_node.id)
                    elif isinstance(slot, ast.Subscript) and isinstance(slot.value, ast.Name):
                        owner = slot.value.id
                        if owner in state.tables:
                            key = self.label(slot.slice, state)
                            if len(state.tables[owner]) >= MAX_ENTRIES and key not in state.tables[owner]:
                                self.limit()
                                state.tables.pop(owner)
                            elif key is None:
                                state.tables.pop(owner)
                            else:
                                state.tables[owner][key] = result
                                self.sources[owner] = stmt
            if isinstance(stmt, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
                state.reachable = False
        return state

    def inspect(self, root: ast.AST, state: State) -> None:
        pending = [root]
        while pending:
            expr = pending.pop()
            if isinstance(expr, (ast.Lambda, ast.GeneratorExp, ast.ListComp, ast.SetComp, ast.DictComp)):
                continue
            if isinstance(expr, ast.BoolOp):
                for operand in expr.values:
                    pending.append(operand)
                    if isinstance(operand, ast.Constant) and bool(operand.value) == isinstance(expr.op, ast.Or):
                        break
                continue
            if isinstance(expr, ast.IfExp) and isinstance(expr.test, ast.Constant):
                pending.append(expr.body if expr.test.value else expr.orelse)
                continue
            if isinstance(expr, ast.NamedExpr) and isinstance(expr.target, ast.Name):
                self.forget(state, expr.target.id)
            if isinstance(expr, ast.Call):
                self.record(expr, state)
            pending.extend(child for child in ast.iter_child_nodes(expr) if not isinstance(child, ast.stmt))

    def invoked_parameter(self, call: ast.Call, state: State) -> Values | None:
        """Prove a direct same-thread invocation in a small local wrapper."""
        if not isinstance(call.func, ast.Name) or call.func.id in state.values:
            return None
        name = call.func.id
        params = self.function.args
        if any(p and p.arg == name for p in [*params.args, *params.posonlyargs, *params.kwonlyargs,
                                               params.vararg, params.kwarg]):
            return None
        nodes = list(scope_nodes(self.function))
        definitions = [n for n in self.function.body if isinstance(n, ast.FunctionDef) and n.name == name]
        if not definitions:
            if any((isinstance(n, ast.Name) and n.id == name and isinstance(n.ctx, (ast.Store, ast.Del)))
                   or (isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and n.name == name)
                   for n in nodes):
                return None
            nodes = list(scope_nodes(self.module))
            definitions = [n for n in self.module.body if isinstance(n, ast.FunctionDef) and n.name == name]
        elif definitions[0].lineno >= call.lineno:
            return None
        if len(definitions) != 1:
            return None
        fn = definitions[0]
        if (fn.decorator_list or len(fn.body) != 1 or fn.args.vararg or fn.args.kwarg
                or fn.args.kwonlyargs or call.keywords or len(call.args) != len(fn.args.args)
                or fn.args.posonlyargs or any(isinstance(a, ast.Starred) for a in call.args)):
            return None
        for node in nodes:
            if (isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
                    and node.name == name and node is not fn):
                return None
            if isinstance(node, ast.Name) and node.id == name and not isinstance(node.ctx, ast.Load):
                return None
            if isinstance(node, (ast.Import, ast.ImportFrom)) and any(
                    (a.asname or a.name) == name for a in node.names):
                return None
        body = fn.body[0]
        if not isinstance(body, (ast.Return, ast.Expr)) or not isinstance(body.value, ast.Call):
            return None
        invoked = body.value
        if (not isinstance(invoked.func, ast.Name) or len(invoked.args) != 1 or invoked.keywords
                or isinstance(invoked.args[0], ast.Starred)):
            return None
        for arg, supplied in zip(fn.args.args, call.args):
            if arg.arg == invoked.func.id:
                options = self.resolve(supplied, state)
                if options & (RUNNERS - {"asyncio.loop.run_forever"}):
                    return options
        return None

    def record(self, call: ast.Call, state: State) -> None:
        target = call.func
        if isinstance(target, ast.Lambda) and len(target.args.args) == len(call.args) == 1:
            body = target.body
            if (isinstance(body, ast.Call) and isinstance(body.func, ast.Name)
                    and body.func.id == target.args.args[0].arg and len(body.args) == 1
                    and not body.keywords and not call.keywords and not target.args.posonlyargs
                    and not target.args.kwonlyargs and not isinstance(body.args[0], ast.Starred)):
                targets = self.resolve(call.args[0], state)
                if len(targets) == 1 and targets <= RUNNERS - {"asyncio.loop.run_forever"}:
                    self.overrides[f"@{id(target)}"] = next(iter(targets))
            return
        if not isinstance(target, (ast.Subscript, ast.Call, ast.IfExp, ast.Name)):
            return
        forwarded = None
        if isinstance(target, ast.Name) and target.id not in state.values:
            if not call.args or not any(isinstance(arg, (ast.Name, ast.Attribute)) for arg in call.args):
                return
            if not any(self.resolve(arg, state) & RUNNERS for arg in call.args):
                return
            forwarded = self.invoked_parameter(call, state)
            if forwarded is None:
                return
        options = (forwarded or self.resolve(target, state)) | self.observations.get(call, frozenset())
        self.observations[call] = options
        if len(options) > MAX_VALUES:
            self.limit()
            self.overrides[f"@{id(target)}"] = ""
            self.candidates.pop(call, None)
            return
        lookup = (isinstance(target, ast.Call) and isinstance(target.func, ast.Attribute)
                  and target.func.attr == "get" and isinstance(target.func.value, ast.Dict))
        if options == UNKNOWN and not (lookup or isinstance(target, ast.Subscript)):

            return
        if len(options) == 1 and next(iter(options)) in _TRACKED:
            self.overrides[f"@{id(target)}"] = next(iter(options))
        elif lookup or isinstance(target, (ast.Subscript, ast.IfExp)) or len(options) > 1:
            self.overrides[f"@{id(target)}"] = ""
        if (options & RUNNERS and isinstance(self.function, ast.AsyncFunctionDef)) or (options & LAUNCHERS and isinstance(self.parents.get(call), ast.Expr)):
            self.candidates[call] = options
            for part in ast.walk(target):
                if (isinstance(part, ast.Name) and part.id in self.sources
                        and self.sources[part.id].lineno <= call.lineno):
                    self.evidence[call] = self.sources[part.id]
                    break

    def invalidate_writes(self, stmt: ast.stmt, state: State) -> None:
        for child in ast.walk(stmt):
            if isinstance(child, ast.Name) and isinstance(child.ctx, (ast.Store, ast.Del)):
                self.forget(state, child.id)
            if (isinstance(child, ast.Subscript) and isinstance(child.ctx, (ast.Store, ast.Del))
                    and isinstance(child.value, ast.Name)):
                state.tables.pop(child.value.id, None)
            if isinstance(child, ast.Attribute) and child.attr != "get" and isinstance(child.value, ast.Name):
                state.tables.pop(child.value.id, None)

    def writer(self, call: ast.Call, state: State) -> tuple[ast.FunctionDef, ast.Module] | None:
        if (not isinstance(call.func, (ast.Name, ast.Attribute)) or len(call.args) + len(call.keywords) != 1
                or any(kw.arg is None for kw in call.keywords)):
            return None
        if isinstance(call.func, ast.Attribute):
            if (not isinstance(call.func.value, ast.Name) or self.graph is None
                    or not self.names.get(call.func.value.id)):
                return None
            name = call.func.value.id
        else:
            name = call.func.id
        args = self.function.args
        if name in state.values or any(p and p.arg == name for p in [
                *args.args, *args.kwonlyargs, *args.posonlyargs, args.vararg, args.kwarg]):
            return None
        module = self.module
        scope: Union[Function, ast.Module] = self.function
        definitions = [n for n in scope.body if isinstance(n, ast.FunctionDef) and n.name == name]
        if definitions and isinstance(call.func, ast.Attribute):
            return None
        if not definitions:
            if self.graph and self.names.get(name):
                imported = self.graph.resolve_call(Path(self.filename), call)
                if imported is None:
                    return None
                _, path, name = imported
                if isinstance(call.func, ast.Attribute):
                    imports = self.graph.imports_by_file.get(Path(self.filename).resolve(), {})
                    if imports.get(name.split(".")[0]) != (path, "*"):
                        return None
                    name = call.func.attr
                if path not in self.graph.module_trees:
                    return None
                module = self.graph.module_trees[path]
            scope = module
            definitions = [n for n in scope.body if isinstance(n, ast.FunctionDef) and n.name == name]
        elif definitions[0].lineno >= call.lineno:
            return None
        if len(definitions) != 1:
            return None
        fn = definitions[0]
        if (fn.decorator_list or len(fn.args.args) != 1 or fn.args.kwonlyargs or fn.args.posonlyargs
                or fn.args.vararg or fn.args.kwarg or len(fn.body) > 32):
            return None
        for node in scope_nodes(scope):
            if isinstance(node, ast.Name) and node.id == name and not isinstance(node.ctx, ast.Load):
                return None
            if isinstance(node, (ast.Import, ast.ImportFrom)) and any(
                    (a.asname or a.name) == name for a in node.names):
                return None
        return fn, module

    def apply_writer(self, call: ast.Call, owner: str, state: State) -> bool:
        resolved = self.writer(call, state)
        if resolved is None:
            return False
        fn, module = resolved
        inherited = stable_names(module, {"asyncio": "asyncio"})
        if fn in self.function.body:
            inherited = self.names
        names = stable_names(fn, inherited)
        parameter = fn.args.args[0].arg
        if call.keywords and call.keywords[0].arg != parameter:
            return False
        changes = state.tables[owner].copy()
        worker = Analysis(fn, names, {}, self.filename, module, max_iterations=self.max_iterations)
        temporary = State(tables={parameter: changes})
        for stmt in fn.body:
            if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
                continue
            if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
                operation = stmt.value
                method = operation.func
                if not (isinstance(method, ast.Attribute) and isinstance(method.value, ast.Name)
                        and method.value.id == parameter and method.attr in {"update", "clear", "setdefault", "pop"}):
                    return False
                for arg in [*operation.args, *(kw.value for kw in operation.keywords)]:
                    if any(isinstance(n, (ast.Call, ast.Starred, ast.NamedExpr, ast.Lambda, ast.comprehension))
                           or isinstance(n, ast.Name) and n.id == parameter for n in ast.walk(arg)):
                        return False
                worker.mutate(operation, temporary)
                if parameter not in temporary.tables or worker.limited:
                    return False
                continue
            if isinstance(stmt, ast.Delete):
                for deleted in stmt.targets:
                    if not (isinstance(deleted, ast.Subscript) and isinstance(deleted.value, ast.Name)
                            and deleted.value.id == parameter):
                        return False
                    key = literal_key(deleted.slice, names)
                    if key is None or PREFIX + key not in changes:
                        return False
                    del changes[PREFIX + key]
                continue
            if not isinstance(stmt, ast.Assign) or len(stmt.targets) != 1:
                return False
            slot = stmt.targets[0]
            if not (isinstance(slot, ast.Subscript) and isinstance(slot.value, ast.Name)
                    and slot.value.id == parameter and isinstance(stmt.value, (ast.Name, ast.Attribute))):
                return False
            label = literal_key(slot.slice, names)
            if label is None or any(isinstance(n, ast.Name) and n.id == parameter for n in ast.walk(stmt.value)):
                return False
            target = qualified(stmt.value, names)
            changes[PREFIX + label] = frozenset({target}) if target in _TRACKED else UNKNOWN
        if len(changes) > MAX_ENTRIES:
            return False
        state.tables[owner] = changes
        return True

    def external_mutation(self, call: ast.Call, owner: str, state: State) -> None:
        if self.apply_writer(call, owner, state):
            return
        if self.review:
            state.escaped.add(owner)
            for change in self.examples.get("mutations", []):
                if (change["line"] == call.lineno and change["name"] == owner
                        and change.get("column", call.col_offset + 1) == call.col_offset + 1):
                    slot = PREFIX + change["key"]
                    table = state.tables[owner]
                    if slot in table or len(table) < MAX_ENTRIES:
                        table[slot] = table.get(slot, UNKNOWN) | frozenset(change["targets"])
                        parent = self.parents.get(call)
                        if isinstance(parent, ast.stmt):
                            self.sources[owner] = parent
        else:
            state.tables.pop(owner, None)

    def mutate(self, call: ast.Call, state: State) -> None:
        if state.tables:
            arguments = [*call.args, *(k.value for k in call.keywords)]
            for arg in arguments:
                if isinstance(arg, ast.Name) and arg.id in state.tables and self.external_call(arg) is call:
                    self.external_mutation(call, arg.id, state)
        method = call.func
        if not isinstance(method, ast.Attribute) or not isinstance(method.value, ast.Name):
            return
        name = method.value.id
        if name not in state.tables or method.attr == "get":
            return
        table = state.tables[name]
        if method.attr == "clear" and not call.args and not call.keywords:
            table.clear()
            return
        if method.attr == "update" and len(call.args) <= 1:
            update = self.table(call.args[0], state) if call.args else {}
            if update is not None and all(kw.arg for kw in call.keywords):
                changes = dict(update)
                for kw in call.keywords:
                    if kw.arg:
                        changes[PREFIX + kw.arg] = self.resolve(kw.value, state)
                if len(table.keys() | changes.keys()) <= MAX_ENTRIES:
                    table.update(changes)
                    return
                self.limit()
        if method.attr == "pop" and len(call.args) in {1, 2} and not call.keywords:
            key = self.label(call.args[0], state)
            if key is not None and (key in table or len(call.args) == 2):
                table.pop(key, None)
                return
        if method.attr == "setdefault" and len(call.args) in {1, 2} and not call.keywords:
            key = self.label(call.args[0], state)
            if key is not None and (key in table or len(table) < MAX_ENTRIES):
                table.setdefault(key, self.resolve(call.args[1], state) if len(call.args) == 2 else UNKNOWN)
                return
        state.tables.pop(name)

    def label(self, expr: ast.expr, state: State) -> str | None:
        keys = self.resolve(expr, state)
        if len(keys) == 1 and next(iter(keys)).startswith(PREFIX):
            return next(iter(keys))
        return None

    def external_call(self, node: ast.Name) -> ast.Call | None:
        parent = self.parents.get(node)
        if isinstance(parent, ast.keyword) and parent.arg:
            parent = self.parents.get(parent)
        if isinstance(parent, ast.Call) and parent.func is not node:
            statement = self.parents.get(parent)
            if isinstance(statement, ast.Expr):
                container = self.parents.get(statement)
                while isinstance(container, (ast.If, ast.With, ast.AsyncWith)):
                    container = self.parents.get(container)
                if container is self.function:
                    return parent
        return None

    def local_table(self, name: str) -> bool:
        for n in ast.walk(self.function):
            if isinstance(n, ast.Name) and n.id == name and isinstance(n.ctx, ast.Load):
                parent = self.parents.get(n)
                if self.external_call(n) is not None:
                    continue
                if isinstance(parent, ast.Subscript) and parent.value is n:
                    container = self.parents.get(parent)
                    if not isinstance(parent.ctx, ast.Load) and not (
                        (isinstance(container, ast.Assign) and len(container.targets) == 1)
                        or isinstance(container, ast.Delete)
                    ):
                        return False
                    continue
                if isinstance(parent, ast.Attribute) and parent.attr in {"get", "clear", "update", "pop", "setdefault"}:
                    call = self.parents.get(parent)
                    if isinstance(call, ast.Call) and call.func is parent:
                        top = self.parents.get(call)
                        if parent.attr == "get" or isinstance(top, ast.Expr) and top.value is call:
                            continue
                return False
        return True

    @staticmethod
    def forget(state: State, key: str) -> None:
        state.values[key] = UNKNOWN
        state.excluded.pop(key, None)
        state.tables.pop(key, None)

    def forward(self, call: ast.Call, state: State) -> Values | None:
        if not isinstance(call.func, (ast.Name, ast.Attribute)):
            return None
        module, filename = self.module, self.filename
        name = call.func.id if isinstance(call.func, ast.Name) else ""
        root = call.func.value if isinstance(call.func, ast.Attribute) else call.func
        if not isinstance(root, ast.Name) or root.id in state.values or root.id not in self.names:
            return None
        params = self.function.args
        if any(a and a.arg == root.id for a in [*params.args, *params.kwonlyargs, *params.posonlyargs,
                                                params.vararg, params.kwarg]):
            return None
        if self.names[root.id] or not name:
            if self.graph is None or not self.names[root.id]:
                return None
            target = self.graph.resolve_call(Path(filename), call)
            if target is None:
                return None
            _, path, name = target
            if isinstance(call.func, ast.Attribute):
                imports = self.graph.imports_by_file.get(Path(filename).resolve(), {})
                if imports.get(root.id) != (path, "*"):
                    return None
                name = call.func.attr
            module = self.graph.module_trees.get(path)
            if module is None:
                return None
            filename = str(path)
        elif any(isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and n.name == name
                 for n in self.function.body):
            return None
        matches = [f for f in module.body if isinstance(f, ast.FunctionDef) and f.name == name]
        if len(matches) != 1:
            return None
        if self.depth >= 3:
            self.limit()
            return UNKNOWN
        helper = matches[0]
        if (helper.decorator_list or len(helper.body) != 1 or not isinstance(helper.body[0], ast.Return)
                or helper.body[0].value is None or helper.args.vararg or helper.args.kwarg
                or helper.args.kwonlyargs or any(isinstance(a, ast.Starred) for a in call.args)):
            return None
        args = [*helper.args.posonlyargs, *helper.args.args]
        if len(call.args) + len(call.keywords) != len(args):
            return None
        inner = State(values={param.arg: self.resolve(value, state)
                              for param, value in zip(args, call.args)})
        for kw in call.keywords:
            if not kw.arg or kw.arg in inner.values or kw.arg not in {a.arg for a in helper.args.args}:
                return None
            inner.values[kw.arg] = self.resolve(kw.value, state)
        bindings = stable_names(helper, stable_names(module, {"asyncio": "asyncio"}))
        child = Analysis(helper, bindings, self.parents, filename, module, self.graph, depth=self.depth + 1,
                         max_iterations=self.max_iterations)
        child.steps = self.steps
        result = child.resolve(helper.body[0].value, inner)
        self.steps = child.steps
        self.limited |= child.limited
        return result

    def example(self, expr: ast.expr) -> Values | None:
        if isinstance(expr, ast.Await) and isinstance(expr.value, ast.Call) and self.examples.get("returns"):
            expr = expr.value
        if isinstance(expr, ast.Call) and self.examples.get("returns"):
            parts: list[str] = []
            target = expr.func
            while isinstance(target, ast.Attribute) and len(parts) < 64:
                parts.append(target.attr)
                target = target.value
            if isinstance(target, ast.Name):
                name = ".".join([target.id, *reversed(parts)])
                sample = (self.return_sites.get((expr.lineno, name, expr.col_offset + 1))
                          or self.return_sites.get((expr.lineno, name, None)))
                if sample:
                    return sample
        if isinstance(expr, ast.Name) and self.local_sites:
            return (self.local_sites.get((expr.lineno, expr.id, expr.col_offset + 1))
                    or self.local_sites.get((expr.lineno, expr.id, None)))
        section, key = "", None
        if isinstance(expr, ast.Call) and expr.args:
            callee = qualified(expr.func, self.names)
            if callee in {"os.getenv", "os.environ.get"}:
                section = "environment"
                key = literal_key(expr.args[0], self.names)
        if isinstance(expr, ast.Subscript) and qualified(expr.value, self.names) == "os.environ":
            section = "environment"
            key = literal_key(expr.slice, self.names)
        if not section:
            path = field_path(expr)
            head, _, tail = path.partition(".")
            section = {"request": "request", "args": "cli", "cli": "cli",
                       "config": "config", "settings": "config"}.get(head, "")
            if section and tail:
                key = tail
        if key is not None:
            raw = self.examples.get(section, {}).get(key)
            if raw:
                return self.samples(raw)
        return None


def field_path(node: ast.expr) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return field_path(node.value) + "." + node.attr
    if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, str):
        return field_path(node.value) + "." + node.slice.value
    if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
            and node.func.attr == "get" and node.args and isinstance(node.args[0], ast.Constant)
            and isinstance(node.args[0].value, str)):
        return field_path(node.func.value) + "." + node.args[0].value
    return ""
