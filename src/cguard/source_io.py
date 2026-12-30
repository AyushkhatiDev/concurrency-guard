"""cguard.source_io alias for concurrency_guard.source_io."""

from concurrency_guard.source_io import (
    read_patch_source,
    read_python_source,
    source_lines,
)

__all__ = ["read_patch_source", "read_python_source", "source_lines"]
