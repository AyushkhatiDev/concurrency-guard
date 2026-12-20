"""Explicit offline examples. Values must never appear in diagnostics."""
from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any

SECTIONS = {"parameters", "environment", "config", "request", "cli"}
MAX_SIZE = 1_048_576
INVALID = "Invalid runtime examples. Check the version 1 schema and input limits."


def _object(items: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(items)
    if len(result) != len(items):
        raise ValueError(INVALID)
    return result


def _values(values: Any) -> None:
    if not isinstance(values, list) or not 1 <= len(values) <= 32:
        raise ValueError(INVALID)
    for value in values:
        if isinstance(value, str) and len(value) <= 128:
            continue
        if value is None or isinstance(value, (int, float)) and math.isfinite(value):
            continue
        raise ValueError(INVALID)


def _site(item: dict[str, Any], fields: set[str]) -> bool:
    column = item.get("column", 1)
    return (set(item) - {"column"} == fields and type(column) is int and column > 0
            and type(item["line"]) is int and item["line"] > 0)


class _Sites:
    def __init__(self) -> None:
        self.columns: dict[tuple[Any, ...], set[int | None]] = {}

    def record(self, identity: tuple[Any, ...], item: dict[str, Any]) -> None:
        columns = self.columns.setdefault(identity, set())
        column = item.get("column")
        if column in columns or None in columns or (column is None and columns):
            raise ValueError(INVALID)
        columns.add(column)


def _validate_inputs(entry: dict[str, Any]) -> None:
    for section in SECTIONS:
        mapping = entry.get(section, {})
        if not isinstance(mapping, dict):
            raise TypeError(INVALID)
        for key, values in mapping.items():
            if not key or len(key) > 128:
                raise ValueError(INVALID)
            _values(values)
    locations = entry.get("locals", [])
    if not isinstance(locations, list):
        raise TypeError(INVALID)
    seen = _Sites()
    for item in locations:
        if (not isinstance(item, dict) or not _site(item, {"name", "line", "values"})
                or not isinstance(item["name"], str) or not item["name"].isidentifier()):
            raise ValueError(INVALID)
        _values(item["values"])
        seen.record((item["line"], item["name"]), item)
    returns = entry.get("returns", [])
    if not isinstance(returns, list) or len(returns) > 128:
        raise ValueError(INVALID)
    calls = _Sites()
    for result_item in returns:
        if (not isinstance(result_item, dict) or not _site(result_item, {"call", "line", "values"})
                or not isinstance(result_item["call"], str) or len(result_item["call"]) > 128
                or not all(part.isidentifier() for part in result_item["call"].split("."))):
            raise ValueError(INVALID)
        call_id = (result_item["line"], result_item["call"])
        calls.record(call_id, result_item)
        _values(result_item["values"])
    mutations = entry.get("mutations", [])
    if not isinstance(mutations, list) or len(mutations) > 128:
        raise ValueError(INVALID)
    writes = _Sites()
    for update in mutations:
        if (not isinstance(update, dict) or not _site(update, {"line", "name", "key", "targets"})
                or not isinstance(update["name"], str) or not update["name"].isidentifier()
                or not isinstance(update["key"], str) or len(update["key"]) > 128):
            raise ValueError(INVALID)
        targets = update["targets"]
        _values(targets)
        if not all(isinstance(v, str) and v in {"asyncio.run", "asyncio.create_task"} for v in targets):
            raise ValueError(INVALID)
        identity = (update["line"], update["name"], update["key"])
        writes.record(identity, update)


def load_examples(path: Path, root: Path) -> dict[str, dict[str, Any]]:
    try:
        with path.open("rb") as stream:
            data = stream.read(MAX_SIZE + 1)
        if len(data) > MAX_SIZE:
            raise ValueError(INVALID)
        obj = json.loads(data.decode("utf-8"), object_pairs_hook=_object)
        if (not isinstance(obj, dict) or set(obj) != {"version", "inputs"}
                or type(obj["version"]) is not int or obj["version"] != 1
                or not isinstance(obj["inputs"], list) or len(obj["inputs"]) > 1024):
            raise ValueError(INVALID)
        result: dict[str, dict[str, Any]] = {}
        for entry in obj["inputs"]:
            if not isinstance(entry, dict) or entry.keys() - SECTIONS - {"file", "function", "locals", "mutations", "returns", "scenarios"}:
                raise ValueError(INVALID)
            file, function = entry["file"], entry["function"]
            if (not isinstance(file, str) or not file or Path(file).is_absolute()
                    or ".." in Path(file).parts or not isinstance(function, str)
                    or not all(part.isidentifier() for part in function.split("."))):
                raise ValueError(INVALID)
            resolved = (root / file).resolve()
            resolved.relative_to(root.resolve())
            functions = result.setdefault(str(resolved), {})
            if function in functions:
                raise ValueError(INVALID)
            if "scenarios" in entry:
                variants = entry["scenarios"]
                if (set(entry) != {"file", "function", "scenarios"} or not isinstance(variants, list)
                        or not 1 <= len(variants) <= 16):
                    raise ValueError(INVALID)
                for variant in variants:
                    if (not isinstance(variant, dict) or not variant
                            or variant.keys() - SECTIONS - {"locals", "mutations", "returns"}):
                        raise ValueError(INVALID)
                    _validate_inputs(variant)
            else:
                _validate_inputs(entry)
            functions[function] = entry
        return result
    except (KeyError, OSError, ValueError, TypeError, OverflowError, RuntimeError):
        raise ValueError(INVALID) from None
