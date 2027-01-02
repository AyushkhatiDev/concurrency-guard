"""Regression tests for concurrency_guard.runner package exports."""

from __future__ import annotations

import concurrency_guard.runner as runner_pkg


def test_runner_package_exports_barrier_types_and_lock_hook() -> None:
    assert "BarrierResult" in runner_pkg.__all__
    assert "DynamicBarrierResult" in runner_pkg.__all__
    assert "enable_for_update_locking" in runner_pkg.__all__
    assert callable(runner_pkg.enable_for_update_locking)
