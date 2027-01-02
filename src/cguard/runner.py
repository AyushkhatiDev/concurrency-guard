"""cguard.runner alias for concurrency_guard.runner."""

from concurrency_guard.runner import (
    BarrierResult,
    DiscoveredTarget,
    DynamicBarrierResult,
    HeadlessVerificationResult,
    discover_fastapi_targets,
    enable_for_update_locking,
    run_barrier_test,
    run_dynamic_barrier_verification,
    synthesize_request_payload,
    verify_function,
)

__all__ = [
    "BarrierResult",
    "DiscoveredTarget",
    "DynamicBarrierResult",
    "HeadlessVerificationResult",
    "discover_fastapi_targets",
    "enable_for_update_locking",
    "run_barrier_test",
    "run_dynamic_barrier_verification",
    "synthesize_request_payload",
    "verify_function",
]
