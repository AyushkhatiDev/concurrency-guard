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
    return None
