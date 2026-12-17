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
