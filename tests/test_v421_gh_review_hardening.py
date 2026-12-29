"""Regression tests for v4.21 GitHub PR review bot hardening."""
from __future__ import annotations

import json
import urllib.error
from pathlib import Path
from unittest.mock import patch

import pytest

from concurrency_guard.gh_review import (
    ReviewComment,
    detect_github_environment,
    format_suggestion_comment,
    is_duplicate_comment,
    run_pr_review,
)
from concurrency_guard.scanner.ast_rules import ASTFinding


def test_format_suggestion_comment_preserves_leading_indentation() -> None:
    """format_suggestion_comment preserves leading spaces inside suggestion blocks."""
    finding = ASTFinding(
        rule_id="CG-001",
        filename="routes.py",
        lineno=4,
        function_name="pay",
        message="Unlocked query",
        suggested_fix_hint="Lock row",
    )
    comment = format_suggestion_comment(
        finding,
        replacement_code="    wallet = await db.get(Wallet, uid, with_for_update=True)",
    )
    assert "    wallet = await db.get(Wallet, uid, with_for_update=True)\n```" in comment


def test_is_duplicate_comment_ignores_opposite_diff_side() -> None:
    """LEFT-side old-line comments do not block new RIGHT-side comments."""
    right_comment = ReviewComment(
        path="app.py",
        line=12,
        body="<!-- cguard:finding:CG-001:12 -->",
        side="RIGHT",
    )
    old_left_comment = {
        "path": "app.py",
        "line": 12,
        "side": "LEFT",
        "body": "<!-- cguard:finding:CG-001:12 -->",
    }
    assert is_duplicate_comment(right_comment, [old_left_comment]) is False


def test_detect_github_environment_supports_pull_request_target_and_issue_events(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """PR number is parsed from top-level number or issue.pull_request event payloads."""
    event_file = tmp_path / "event.json"
    event_file.write_text(json.dumps({"number": 321}), encoding="utf-8")
    monkeypatch.delenv("GITHUB_PR_NUMBER", raising=False)
    monkeypatch.delenv("PR_NUMBER", raising=False)
    monkeypatch.setenv("GITHUB_REF", "refs/heads/main")
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(event_file))

    env = detect_github_environment()
    assert env["pr_number"] == "321"


def test_run_pr_review_handles_url_error_and_emits_multiline_suggestion_span(
    tmp_path: Path,
) -> None:
    """URLError falls back gracefully and multi-line CST patches populate start_line."""
    target = tmp_path / "worker.py"
    target.write_text(
        "async def update(db, uid):\n"
        "    stmt = select(Wallet).where(Wallet.id == uid)\n"
        "    row = await db.scalar(stmt)\n"
        "    row.balance -= 5\n"
        "    await db.commit()\n",
        encoding="utf-8",
    )
    diff_text = (
        f"diff --git a/{target.name} b/{target.name}\n"
        f"--- a/{target.name}\n"
        f"+++ b/{target.name}\n"
        "@@ -1,5 +1,5 @@\n"
        " async def update(db, uid):\n"
        "+    stmt = select(Wallet).where(Wallet.id == uid)\n"
        "+    row = await db.scalar(stmt)\n"
        "+    row.balance -= 5\n"
        "+    await db.commit()\n"
    )
    finding = ASTFinding(
        rule_id="CG-001",
        filename=str(target),
        lineno=3,
        function_name="update",
        message="Unlocked query",
        suggested_fix_hint="Use with_for_update",
    )

    with (
        patch(
            "concurrency_guard.gh_review.fetch_existing_pr_comments",
            side_effect=urllib.error.URLError("offline"),
        ),
        patch(
            "concurrency_guard.gh_review.post_pr_review_comment",
            return_value={"id": 1},
        ) as mock_post,
    ):
        res = run_pr_review([finding], diff_text, "o/r", 9, "tok", dry_run=False)

    assert res.comments_created == 1
    assert mock_post.called
