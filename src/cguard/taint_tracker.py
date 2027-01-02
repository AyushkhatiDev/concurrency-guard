"""cguard.taint_tracker alias for concurrency_guard.scanner.taint_tracker."""

from concurrency_guard.scanner.taint_tracker import (
    TaintFinding,
    find_tainted_shared_state_mutations,
    find_tainted_shared_state_mutations_in_source,
)

__all__ = [
    "TaintFinding",
    "find_tainted_shared_state_mutations",
    "find_tainted_shared_state_mutations_in_source",
]
