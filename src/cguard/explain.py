"""cguard.explain alias for concurrency_guard.explain."""

from concurrency_guard.explain import (
    EXAMPLES,
    IMPACT,
    explain_rule,
    format_rule_summary,
    list_auto_fixable_rules,
    list_supported_rules,
)

__all__ = [
    "EXAMPLES",
    "IMPACT",
    "explain_rule",
    "format_rule_summary",
    "list_auto_fixable_rules",
    "list_supported_rules",
]
