"""cguard.async_rules alias for concurrency_guard.async_rules."""

from concurrency_guard.async_rules import (
    MAX_SESSION_PATHS,
    async_lock_contexts,
    asyncio_names,
    handler_reraises,
    is_async_lock_name,
    joined_task_names,
    local_nodes,
    session_kind,
    session_symbols,
    shared_sessions,
    swallowed_cancellation,
    task_coroutine,
)

__all__ = [
    "MAX_SESSION_PATHS",
    "async_lock_contexts",
    "asyncio_names",
    "handler_reraises",
    "is_async_lock_name",
    "joined_task_names",
    "local_nodes",
    "session_kind",
    "session_symbols",
    "shared_sessions",
    "swallowed_cancellation",
    "task_coroutine",
]
