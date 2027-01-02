"""Headless barrier verification for arbitrary Python callables.

Unlike the HTTP verifier, this runner imports a user-selected source file into
an isolated module namespace and observes in-memory mutable state directly.
"""

from __future__ import annotations

import asyncio
import hashlib
import importlib
import importlib.util
import inspect
import sys
import threading
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any, TypedDict

from concurrency_guard.runner.barrier_engine import Barrier


class HeadlessVerificationResult(TypedDict):
    """Observed state and invariant outcome from a headless stress run."""

    function_name: str
    workers: int
    execution_mode: str
    state_name: str
    key: str
    initial_value: int
    expected_value: int
    actual_value: int
    completed_workers: int
    worker_errors: int
    invariant_violated: bool


def load_function(file_path: Path, function_name: str) -> tuple[ModuleType, Callable[..., Any]]:
    """Import ``function_name`` from a source file under an isolated module name."""
    clean_name = function_name.strip()
    if not clean_name:
        raise ValueError("Function name must not be empty.")
    resolved = file_path.resolve()
    package_parts: list[str] = []
    cursor = resolved.parent
    while (cursor / "__init__.py").is_file():
        package_parts.insert(0, cursor.name)
        cursor = cursor.parent
    added_sys_path = False
    cursor_str = str(cursor)
    if package_parts and cursor_str not in sys.path:
        sys.path.insert(0, cursor_str)
        added_sys_path = True
    module_id = hashlib.sha256(str(resolved).encode()).hexdigest()[:12]
    qualified = ".".join([*package_parts, resolved.stem]) if package_parts else f"cguard_target_{module_id}"
    try:
        if package_parts:
            importlib.import_module(".".join(package_parts))
        spec = importlib.util.spec_from_file_location(qualified, resolved)
        if spec is None or spec.loader is None:
            raise ValueError(f"Unable to create an import specification for {file_path}.")
        module = importlib.util.module_from_spec(spec)
        had_previous = qualified in sys.modules
        previous_mod = sys.modules.get(qualified)
        sys.modules[qualified] = module
        try:
            spec.loader.exec_module(module)
        except Exception:
            if had_previous and previous_mod is not None:
                sys.modules[qualified] = previous_mod
            else:
                sys.modules.pop(qualified, None)
            raise
    finally:
        if added_sys_path and cursor_str in sys.path:
            sys.path.remove(cursor_str)
    target = getattr(module, clean_name, None)
    if target is None or not callable(target):
        raise ValueError(f"Function '{function_name}' was not found in {file_path}.")
    return module, target


def _select_state(module: ModuleType) -> tuple[str, dict[str, Any]]:
    for name, value in vars(module).items():
        if not name.startswith("_") and isinstance(value, dict):
            return name, value
    return "synthesized_state", {}


def _synthesize_arguments(target: Callable[..., Any], state: dict[str, Any]) -> tuple[list[Any], dict[str, Any]]:
    """Supply deterministic primitives and the observed shared dictionary by name."""
    args: list[Any] = []
    kwargs: dict[str, Any] = {}
    for parameter in inspect.signature(target).parameters.values():
        if parameter.kind in {parameter.VAR_POSITIONAL, parameter.VAR_KEYWORD}:
            continue
        if parameter.default is not inspect.Parameter.empty:
            continue
        lower = parameter.name.lower()
        ann = parameter.annotation
        if any(token in lower for token in ("state", "dict", "cache", "mapping", "data", "store")):
            value: Any = state
        elif "key" in lower or "name" in lower or ann in (str, "str"):
            value = "count"
        elif (
            any(token in lower for token in ("amount", "value", "increment", "delta", "count"))
            or lower == "id"
            or lower.endswith("_id")
            or ann in (int, "int")
        ):
            value = 1
        elif ann in (float, "float"):
            value = 1.0
        elif ann in (bool, "bool"):
            value = True
        else:
            value = SimpleNamespace()
        if parameter.kind is parameter.KEYWORD_ONLY:
            kwargs[parameter.name] = value
        else:
            args.append(value)
    return args, kwargs


def _numeric_state(state: dict[str, Any]) -> tuple[str, int]:
    for key, value in state.items():
        if isinstance(value, int) and not isinstance(value, bool):
            return str(key), value
    return "count", 0


async def _verify_async(
    target: Callable[..., Any], args: list[Any], kwargs: dict[str, Any], workers: int
) -> tuple[int, int]:
    barrier = Barrier(workers)

    async def worker() -> bool:
        await barrier.wait()
        try:
            await target(*args, **kwargs)
            return True
        except Exception:  # noqa: BLE001
            return False

    results = await asyncio.gather(*(worker() for _ in range(workers)))
    return sum(results), workers - sum(results)


def _verify_sync(
    target: Callable[..., Any], args: list[Any], kwargs: dict[str, Any], workers: int
) -> tuple[int, int]:
    barrier = threading.Barrier(workers)

    def worker() -> bool:
        try:
            barrier.wait()
            target(*args, **kwargs)
            return True
        except Exception:  # noqa: BLE001
            return False

    with ThreadPoolExecutor(max_workers=workers) as executor:
        results = list(executor.map(lambda _: worker(), range(workers)))
    return sum(results), workers - sum(results)


def verify_function(file_path: Path, function_name: str, workers: int = 20) -> HeadlessVerificationResult:
    """Barrier-stress a raw callable and verify a numeric shared-dict invariant."""
    if workers < 2:
        raise ValueError("Headless verification requires at least two workers.")
    module, target = load_function(file_path, function_name)
    state_name, state = _select_state(module)
    args, kwargs = _synthesize_arguments(target, state)
    key, initial_value = _numeric_state(state)

    # Measure the callable's actual one-run effect in a fresh module before
    # extrapolating. This supports deductions and arbitrary deterministic deltas.
    baseline_module, baseline_target = load_function(file_path, function_name)
    _, baseline_state = _select_state(baseline_module)
    baseline_args, baseline_kwargs = _synthesize_arguments(baseline_target, baseline_state)
    baseline_key, baseline_initial = _numeric_state(baseline_state)
    try:
        if inspect.iscoroutinefunction(baseline_target):
            asyncio.run(baseline_target(*baseline_args, **baseline_kwargs))
        else:
            baseline_target(*baseline_args, **baseline_kwargs)
    except Exception as exc:
        raise ValueError(f"Baseline invocation for '{function_name}' failed: {exc}") from exc
    baseline_after = baseline_state.get(baseline_key, baseline_initial)
    single_delta = baseline_after - baseline_initial if type(baseline_after) is int else 0

    if inspect.iscoroutinefunction(target):
        completed, errors = asyncio.run(_verify_async(target, args, kwargs, workers))
        mode = "asyncio"
    else:
        completed, errors = _verify_sync(target, args, kwargs, workers)
        mode = "threading"

    actual_value = state.get(key, 0)
    if not isinstance(actual_value, int) or isinstance(actual_value, bool):
        actual_value = 0
    expected_value = initial_value + (single_delta * completed)
    return HeadlessVerificationResult(
        function_name=function_name,
        workers=workers,
        execution_mode=mode,
        state_name=state_name,
        key=key,
        initial_value=initial_value,
        expected_value=expected_value,
        actual_value=actual_value,
        completed_workers=completed,
        worker_errors=errors,
        invariant_violated=completed > 0 and actual_value != expected_value,
    )
