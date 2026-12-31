"""Bounded operations on abstract scalar and literal selector values."""
from __future__ import annotations

import ast

from concurrency_guard.runtime_keys import PREFIX


def truth_of(value: str) -> bool | None:
    if value.startswith(PREFIX):
        return len(value) > len(PREFIX)
    if value.startswith("scalar:") and value[7:].removeprefix("-").isdigit():
        return value[7:] != "0"
    if value == "scalar:True":
        return True
    if value in {"scalar:False", "scalar:None"}:
        return False
    if value.startswith("scalar:") and len(value) <= 164:
        try:
            numeric = float(value[7:])
        except ValueError:
            return None
        return bool(numeric)
    return None


STRING_PREDICATES = {
    "isalpha": str.isalpha, "isascii": str.isascii, "isdecimal": str.isdecimal,
    "isdigit": str.isdigit, "isnumeric": str.isnumeric, "isalnum": str.isalnum,
    "isidentifier": str.isidentifier, "isspace": str.isspace, "isprintable": str.isprintable,
    "islower": str.islower, "isupper": str.isupper, "istitle": str.istitle,
}


def string_guard(test: ast.Call, values: frozenset[str], truth: bool) -> frozenset[str]:
    method = test.func
    if (isinstance(method, ast.Attribute) and not test.args and not test.keywords
            and method.attr in STRING_PREDICATES):
        predicate = STRING_PREDICATES[method.attr]
        return frozenset(v for v in values if not v.startswith(PREFIX) or predicate(v[len(PREFIX):]) == truth)
    if (not isinstance(method, ast.Attribute) or method.attr not in {"startswith", "endswith"}
            or len(test.args) != 1 or test.keywords):
        return values
    arg = test.args[0]
    suffixes: tuple[str, ...]
    if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
        suffixes = (arg.value,)
    elif (isinstance(arg, ast.Tuple)
          and all(isinstance(elt, ast.Constant) and isinstance(elt.value, str) for elt in arg.elts)):
        suffixes = tuple(str(elt.value) for elt in arg.elts if isinstance(elt, ast.Constant))
    else:
        return values
    if not suffixes:
        return frozenset() if truth else values
    check = str.startswith if method.attr == "startswith" else str.endswith
    return frozenset(v for v in values if not v.startswith(PREFIX) or check(v[len(PREFIX):], suffixes) == truth)


def field(value: str, method: str, delimiter: str | None, index: int, limit: int) -> str:
    if not value.startswith(PREFIX) or delimiter == "" or (delimiter is not None and len(delimiter) > 128):
        return ""
    text = value[len(PREFIX):]
    parts: list[str] | tuple[str, str, str]
    if method in {"partition", "rpartition"}:
        if delimiter is None:
            return ""
        parts = text.partition(delimiter) if method == "partition" else text.rpartition(delimiter)
    else:
        parts = text.split(delimiter, limit) if method == "split" else text.rsplit(delimiter, limit)
    if not -len(parts) <= index < len(parts):
        return ""
    return PREFIX + parts[index]
