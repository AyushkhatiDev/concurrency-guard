"""cguard.cfg alias for concurrency_guard.cfg."""

from concurrency_guard.cfg import (
    BasicBlock,
    CFGLimitError,
    FunctionCFG,
    LockFacts,
    build_function_cfg,
    compute_locked_paths,
    expression_nodes,
    lock_states,
    mutation_protection,
    query_info,
)

__all__ = [
    "BasicBlock",
    "CFGLimitError",
    "FunctionCFG",
    "LockFacts",
    "build_function_cfg",
    "compute_locked_paths",
    "expression_nodes",
    "lock_states",
    "mutation_protection",
    "query_info",
]
