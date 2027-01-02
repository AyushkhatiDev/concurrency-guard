"""Regression tests for cguard.runner, patcher, reporter, taint_tracker, suppression, and explain mirrors."""

from __future__ import annotations

import sys

import cguard.explain as cg_explain
import cguard.patcher as cg_patcher
import cguard.reporter as cg_reporter
import cguard.runner as cg_runner
import cguard.suppression as cg_suppression
import cguard.taint_tracker as cg_taint
from concurrency_guard.explain import list_auto_fixable_rules
from concurrency_guard.patcher import apply_all_fixes
from concurrency_guard.reporter import generate_github_pr_markdown
from concurrency_guard.runner import verify_function
from concurrency_guard.scanner.suppression import SuppressionFilter
from concurrency_guard.scanner.taint_tracker import find_tainted_shared_state_mutations_in_source


def test_new_cguard_mirror_modules_match_concurrency_guard() -> None:
    for mod_name in (
        "cguard.patcher",
        "cguard.reporter",
        "cguard.runner",
        "cguard.suppression",
        "cguard.taint_tracker",
    ):
        assert mod_name in sys.modules

    assert cg_explain.list_auto_fixable_rules is list_auto_fixable_rules
    assert cg_patcher.apply_all_fixes is apply_all_fixes
    assert cg_reporter.generate_github_pr_markdown is generate_github_pr_markdown
    assert cg_runner.verify_function is verify_function
    assert cg_suppression.SuppressionFilter is SuppressionFilter
    assert cg_taint.find_tainted_shared_state_mutations_in_source is find_tainted_shared_state_mutations_in_source
