"""cguard.suppression alias for concurrency_guard.scanner.suppression."""

from concurrency_guard.scanner.suppression import (
    DIRECTIVE_RE,
    FileSuppressionRecord,
    SuppressionFilter,
    extract_comments_from_source,
    parse_rules,
)

__all__ = [
    "DIRECTIVE_RE",
    "FileSuppressionRecord",
    "SuppressionFilter",
    "extract_comments_from_source",
    "parse_rules",
]
