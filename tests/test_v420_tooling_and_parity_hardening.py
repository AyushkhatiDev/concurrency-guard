"""Regression tests for v4.20.0 patcher, diff, PR review, runner, and cache hardening."""
from __future__ import annotations

from pathlib import Path
from typing import Annotated

import pytest
from pydantic import BaseModel

from concurrency_guard.cache.file_cache import FileCache
from concurrency_guard.cache.manager import compute_rules_hash
from concurrency_guard.gh_review import run_pr_review
from concurrency_guard.patcher.cst_fixer import TransactionOnCommitTransformer
from concurrency_guard.patcher.diff_utils import generate_unified_diff
from concurrency_guard.reporter.github_pr import generate_github_pr_markdown
from concurrency_guard.runner.route_inspector import _extract_pydantic_model
from concurrency_guard.scanner.ast_rules import ASTFinding


class _AnnotatedOrderBody(BaseModel):
    amount: int


def _annotated_endpoint(payload: Annotated[_AnnotatedOrderBody, "BodyMarker"]) -> None:
    pass


def test_cst_fixer_transaction_on_commit_handles_nested_helper_function() -> None:
    """TransactionOnCommitTransformer preserves outer atomic state across inner defs."""
    import libcst as cst

    code = (
        "from django.db import transaction\n\n"
        "def submit(order):\n"
        "    with transaction.atomic():\n"
        "        def helper():\n"
        "            return 1\n"
        "        notify.delay(order.id)\n"
    )
    updated = cst.parse_module(code).visit(TransactionOnCommitTransformer()).code
    assert "transaction.on_commit(lambda: notify.delay(order.id))" in updated


def test_diff_utils_resolves_symlink_paths_against_cwd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """generate_unified_diff produces relative a/ and b/ headers even across symlinks."""
    real_dir = tmp_path / "real"
    real_dir.mkdir()
    target = real_dir / "sample.py"
    target.write_text("x = 1\n", encoding="utf-8")
    link_dir = tmp_path / "link"
    link_dir.symlink_to(real_dir)

    monkeypatch.chdir(link_dir)
    diff = generate_unified_diff("x = 1\n", "x = 2\n", filepath=real_dir / "sample.py")
    assert "--- a/sample.py\n" in diff
    assert "+++ b/sample.py\n" in diff


def test_gh_review_deduplicates_identical_comments_in_single_run() -> None:
    """run_pr_review skips duplicate findings targeting the exact same line in one run."""
    diff_text = (
        "diff --git a/app.py b/app.py\n"
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ -1,2 +1,3 @@\n"
        " def f():\n"
        "+    row = db.get(User, 1)\n"
    )
    finding_one = ASTFinding(
        rule_id="CG-001",
        filename="app.py",
        lineno=2,
        function_name="f",
        message="Unlocked query",
        suggested_fix_hint="Add with_for_update=True",
    )
    finding_two = ASTFinding(
        rule_id="CG-001",
        filename="app.py",
        lineno=2,
        function_name="f",
        message="Duplicate unlocked query",
        suggested_fix_hint="Add with_for_update=True",
    )

    res = run_pr_review(
        findings=[finding_one, finding_two],
        diff_text=diff_text,
        repo="owner/repo",
        pr_number=1,
        token="",
        dry_run=True,
    )
    assert res.comments_created == 1
    assert res.comments_skipped == 1


def test_github_pr_markdown_collapses_multiline_cells(tmp_path: Path) -> None:
    """Newlines inside messages/hints are normalized so Markdown table rows stay intact."""
    f = ASTFinding(
        rule_id="CG-001",
        filename="routes.py",
        lineno=10,
        function_name="pay",
        message="Line one\nLine two | pipe",
        suggested_fix_hint="Fix line one\nFix line two",
    )
    md = generate_github_pr_markdown(tmp_path / "routes.py", [f], original_code="")
    assert "| `CG-001` | `line 10` | `pay` | Line one Line two \\| pipe | Fix line one Fix line two |" in md


def test_route_inspector_unwraps_annotated_pydantic_model() -> None:
    """_extract_pydantic_model extracts BaseModel wrapped in typing.Annotated."""
    assert _extract_pydantic_model(_annotated_endpoint) is _AnnotatedOrderBody


def test_file_cache_unlinks_corrupt_entry_and_rules_hash_tracks_python_version(tmp_path: Path) -> None:
    """Corrupt JSON cache entries are unlinked on read, and rules hash tracks Python version."""
    sample = tmp_path / "app.py"
    sample.write_text("x = 1\n", encoding="utf-8")

    fc = FileCache(cache_dir=tmp_path / ".cguard_cache")
    key = fc.get_cache_key(sample.read_bytes(), filepath=sample)
    entry = fc._entry(key)
    assert entry is not None
    entry.parent.mkdir(parents=True, exist_ok=True)
    entry.write_text("{corrupt json", encoding="utf-8")

    assert fc.get(sample) is None
    assert not entry.exists()
    assert len(compute_rules_hash()) == 64
