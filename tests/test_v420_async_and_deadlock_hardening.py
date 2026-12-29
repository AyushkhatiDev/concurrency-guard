"""Regression tests for v4.20.0 async, callback, coroutine, and deadlock hardening."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

from concurrency_guard.config import CGuardConfig
from concurrency_guard.scanner.ast_rules import scan_directory, scan_file


def test_deadlock_graph_resolves_annassign_cross_module_locks(tmp_path: Path) -> None:
    """Annotated module-level locks keep distinct cross-module lock identities."""
    locks_mod = tmp_path / "locks.py"
    locks_mod.write_text(
        "import threading\n"
        "lock_a: threading.Lock = threading.Lock()\n"
        "lock_b: threading.Lock = threading.Lock()\n",
        encoding="utf-8",
    )
    worker_one = tmp_path / "worker_one.py"
    worker_one.write_text(
        "from locks import lock_a, lock_b\n"
        "def run_one():\n"
        "    with lock_a:\n"
        "        with lock_b:\n"
        "            return 1\n",
        encoding="utf-8",
    )
    worker_two = tmp_path / "worker_two.py"
    worker_two.write_text(
        "from locks import lock_a, lock_b\n"
        "def run_two():\n"
        "    with lock_b:\n"
        "        with lock_a:\n"
        "            return 2\n",
        encoding="utf-8",
    )

    findings = scan_directory(tmp_path)
    rule_ids = {f.rule_id for f in findings}
    assert rule_ids & {"CG-013", "CG-029"}


def test_callback_contracts_pairs_siblings_inside_nested_block(tmp_path: Path) -> None:
    """CG-042 review mode pairs preceding assignments inside nested if/with blocks."""
    target = tmp_path / "nested_hook.py"
    target.write_text(
        "import atexit\n\n"
        "async def async_cleanup():\n"
        "    return 1\n\n"
        "def sync_cleanup():\n"
        "    return 2\n\n"
        "def register_cleanup(flag: bool, enabled: bool):\n"
        "    if enabled:\n"
        "        handler = async_cleanup if flag else sync_cleanup\n"
        "        atexit.register(handler)\n",
        encoding="utf-8",
    )

    without_review = [f for f in scan_file(target) if f.rule_id in {"CG-041", "CG-042"}]
    assert without_review == []

    with_review = [
        f for f in scan_file(target, config=CGuardConfig(review_dispatch=True)) if f.rule_id == "CG-042"
    ]
    assert len(with_review) == 1


def test_callbacks_flags_runner_passed_via_keyword_argument(tmp_path: Path) -> None:
    """CG-040 catches asyncio.run passed by keyword (`callback=asyncio.run`)."""
    target = tmp_path / "kw_callback.py"
    target.write_text(
        "import asyncio\n\n"
        "async def handler():\n"
        "    loop = asyncio.get_running_loop()\n"
        "    loop.call_soon(callback=asyncio.run)\n",
        encoding="utf-8",
    )

    findings = [f for f in scan_file(target) if f.rule_id == "CG-040"]
    assert len(findings) == 1


@pytest.mark.skipif(sys.version_info < (3, 10), reason="match/case requires Python 3.10+")
def test_coroutine_reuse_preserved_across_match_case_arms(tmp_path: Path) -> None:
    """CG-036 preserves pre-match coroutine bindings and detects reuse inside match arms."""
    target = tmp_path / "match_reuse.py"
    target.write_text(
        "async def work():\n"
        "    return 1\n\n"
        "async def handler(mode: str):\n"
        "    coro = work()\n"
        "    match mode:\n"
        "        case 'a':\n"
        "            await coro\n"
        "            await coro\n"
        "        case _:\n"
        "            await coro\n",
        encoding="utf-8",
    )

    findings = [f for f in scan_file(target) if f.rule_id == "CG-036"]
    assert len(findings) == 1


@pytest.mark.skipif(sys.version_info < (3, 11), reason="asyncio.Runner requires Python 3.11+")
def test_nested_runs_detects_assigned_asyncio_runner_variable(tmp_path: Path) -> None:
    """CG-037 flags `runner = asyncio.Runner(); runner.run(...)` inside async def."""
    target = tmp_path / "runner_var.py"
    target.write_text(
        "import asyncio\n\n"
        "async def inner():\n"
        "    return 1\n\n"
        "async def outer():\n"
        "    runner = asyncio.Runner()\n"
        "    return runner.run(inner())\n",
        encoding="utf-8",
    )

    findings = [f for f in scan_file(target) if f.rule_id == "CG-037"]
    assert len(findings) == 1


def test_shared_state_detects_init_attribute_and_lock_declarations(tmp_path: Path) -> None:
    """CG-030 tracks self.<attr> initialized in __init__ and respects __init__ locks."""
    target = tmp_path / "init_state.py"
    target.write_text(
        "import asyncio\n\n"
        "async def fetch():\n"
        "    return 1\n\n"
        "class UnsafeWorker:\n"
        "    def __init__(self):\n"
        "        self.items = []\n\n"
        "    async def update(self):\n"
        "        size = len(self.items)\n"
        "        await fetch()\n"
        "        self.items.append(size)\n\n"
        "class SafeWorker:\n"
        "    def __init__(self):\n"
        "        self.items = []\n"
        "        self.lock = asyncio.Lock()\n\n"
        "    async def update(self):\n"
        "        async with self.lock:\n"
        "            size = len(self.items)\n"
        "            await fetch()\n"
        "            self.items.append(size)\n",
        encoding="utf-8",
    )

    findings = [f for f in scan_file(target) if f.rule_id == "CG-030"]
    assert len(findings) == 1
    assert "UnsafeWorker.items" in findings[0].message


def test_deadlock_graph_tracks_semaphore_inversion_without_lock_in_name(tmp_path: Path) -> None:
    """CG-029 tracks Semaphore/BoundedSemaphore inversion regardless of variable name."""
    gates = tmp_path / "gates.py"
    gates.write_text(
        "import threading\n\n"
        "gate_alpha = threading.Semaphore(1)\n"
        "gate_beta = threading.BoundedSemaphore(1)\n",
        encoding="utf-8",
    )
    worker_a = tmp_path / "worker_a.py"
    worker_a.write_text(
        "from gates import gate_alpha, gate_beta\n\n"
        "def run_a():\n"
        "    with gate_alpha:\n"
        "        with gate_beta:\n"
        "            return 1\n",
        encoding="utf-8",
    )
    worker_b = tmp_path / "worker_b.py"
    worker_b.write_text(
        "from gates import gate_alpha, gate_beta\n\n"
        "def run_b():\n"
        "    with gate_beta:\n"
        "        with gate_alpha:\n"
        "            return 2\n",
        encoding="utf-8",
    )

    findings = scan_directory(tmp_path)
    assert any(f.rule_id in {"CG-013", "CG-029"} for f in findings)


@pytest.mark.skipif(sys.version_info < (3, 10), reason="match/case requires Python 3.10+")
def test_async_rules_try_and_match_session_and_canonical_imports(tmp_path: Path) -> None:
    """asyncio.locks / asyncio.exceptions canonicalization and try/match session flow work."""
    target = tmp_path / "canon_async.py"
    target.write_text(
        "from asyncio.exceptions import CancelledError\n\n"
        "async def work():\n"
        "    return 1\n\n"
        "async def handler(kind: str):\n"
        "    try:\n"
        "        match kind:\n"
        "            case 'x':\n"
        "                await work()\n"
        "            case _:\n"
        "                await work()\n"
        "    except CancelledError:\n"
        "        pass\n",
        encoding="utf-8",
    )

    findings = [f for f in scan_file(target) if f.rule_id == "CG-033"]
    assert len(findings) == 1

