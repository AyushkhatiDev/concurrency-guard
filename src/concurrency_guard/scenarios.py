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
            if not isinstance(entry, dict) or entry.keys() - SECTIONS - {"file", "function", "locals"}:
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
            for section in SECTIONS:
                mapping = entry.get(section, {})
                if not isinstance(mapping, dict):
                    raise ValueError(INVALID)
                for key, values in mapping.items():
                    if not key or len(key) > 128:
                        raise ValueError(INVALID)
                    _values(values)
            locations = entry.get("locals", [])
            if not isinstance(locations, list):
                raise ValueError(INVALID)
            seen = set()
            for item in locations:
                if (not isinstance(item, dict) or set(item) != {"name", "line", "values"}
                        or type(item["line"]) is not int or item["line"] < 1
                        or not isinstance(item["name"], str) or not item["name"].isidentifier()
                        or (item["line"], item["name"]) in seen):
                    raise ValueError(INVALID)
                _values(item["values"])
                seen.add((item["line"], item["name"]))
            functions[function] = entry
        return result
    except (KeyError, OSError, ValueError, TypeError, OverflowError, RuntimeError):
        raise ValueError(INVALID) from None
