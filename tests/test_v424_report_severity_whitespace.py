"""Regression tests for whitespace trimming in get_finding_severity."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any, cast

from concurrency_guard.report import get_finding_severity
from concurrency_guard.scanner.ast_rules import ASTFinding


def test_get_finding_severity_strips_whitespace_on_explicit_and_confidence() -> None:
    custom = ASTFinding("ACME-001", "app.py", 1, "fn", "msg", "fix", confidence="  medium ")
    assert get_finding_severity(custom) == "MEDIUM"

    explicit = cast(ASTFinding, SimpleNamespace(rule_id="ACME-002", severity=" low ", confidence="HIGH"))
    assert get_finding_severity(explicit) == "LOW"

    high_obj: Any = ASTFinding("ACME-003", "app.py", 1, "fn", "msg", "fix", confidence="\thigh\n")
    assert get_finding_severity(high_obj) == "HIGH"
