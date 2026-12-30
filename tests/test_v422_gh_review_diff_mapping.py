"""Regression tests for GitHub PR diff line mapping and repo_root forwarding."""

from __future__ import annotations

from pathlib import Path

from concurrency_guard.gh_review import (
    _normalize_path,
    map_finding_to_pr_diff,
    parse_unified_diff,
    run_pr_review,
)
from concurrency_guard.scanner.ast_rules import ASTFinding


def test_normalize_path_converts_backslashes_and_dot_prefixes() -> None:
    assert _normalize_path(r".\app\routers\wallet.py") == "app/routers/wallet.py"
    assert _normalize_path(r".\src\service.py") == "src/service.py"


def test_parse_unified_diff_ignores_deleted_only_hunks() -> None:
    diff = """diff --git a/app.py b/app.py
--- a/app.py
+++ b/app.py
@@ -10,3 +10,0 @@
-x = 1
-y = 2
-z = 3
"""
    parsed = parse_unified_diff(diff)
    assert "app.py" in parsed
    assert parsed["app.py"].hunks[0].new_count == 0
    assert parsed["app.py"].hunks[0].modified_lines == set()
    finding = ASTFinding("CG-001", "app.py", 10, "fn", "Unlocked read", "Use with_for_update")
    assert map_finding_to_pr_diff(finding, diff) is None


def test_run_pr_review_uses_repo_root_for_dry_run_suggestions(tmp_path: Path) -> None:
    src = tmp_path / "app" / "wallet.py"
    src.parent.mkdir(parents=True)
    src.write_text(
        "async def pay(db, uid: int):\n"
        "    wallet = await db.get(Wallet, uid)\n"
        "    wallet.balance -= 10\n"
        "    await db.commit()\n",
        encoding="utf-8",
    )
    diff = """diff --git a/app/wallet.py b/app/wallet.py
--- a/app/wallet.py
+++ b/app/wallet.py
@@ -1,4 +1,4 @@
 async def pay(db, uid: int):
-    pass
+    wallet = await db.get(Wallet, uid)
     wallet.balance -= 10
     await db.commit()
"""
    finding = ASTFinding("CG-001", "app/wallet.py", 2, "pay", "Unlocked read", "Add with_for_update")
    res = run_pr_review(
        [finding],
        diff,
        "owner/repo",
        42,
        "",
        dry_run=True,
        repo_root=tmp_path,
    )
    assert res.comments_created == 1
    assert "with_for_update=True" in res.comments[0]["body"]
