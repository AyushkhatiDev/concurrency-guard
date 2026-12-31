"""Regression tests for CLI fix diffs, verify worker checks, and gh-review paths."""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from concurrency_guard.cli import app


def test_cli_fix_diff_resolves_symlink_relative_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real_dir = tmp_path / "real"
    real_dir.mkdir()
    src = real_dir / "svc.py"
    src.write_text("import time\nasync def f() -> None:\n    time.sleep(0.1)\n", encoding="utf-8")
    link_dir = tmp_path / "link"
    link_dir.symlink_to(real_dir)
    monkeypatch.chdir(real_dir)

    runner = CliRunner()
    res = runner.invoke(app, ["fix", str(link_dir / "svc.py"), "--diff"])
    assert res.exit_code == 0, res.output
    assert "--- a/svc.py" in res.stdout


def test_cli_verify_rejects_single_worker_cleanly(tmp_path: Path) -> None:
    src = tmp_path / "empty.py"
    src.write_text("x = 1\n", encoding="utf-8")
    runner = CliRunner()
    res = runner.invoke(app, ["verify", str(src), "--workers", "1"])
    assert res.exit_code == 2
    assert "at least 2" in res.output


def test_cli_gh_review_dry_run_works_outside_repo_cwd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    src = repo / "app.py"
    src.write_text(
        "async def pay(db, uid: int) -> None:\n"
        "    w = await db.get(Wallet, uid)\n"
        "    w.balance -= 5\n"
        "    await db.commit()\n",
        encoding="utf-8",
    )
    other = tmp_path / "elsewhere"
    other.mkdir()
    monkeypatch.chdir(other)

    runner = CliRunner()
    res = runner.invoke(app, ["gh-review", str(repo), "--dry-run"])
    assert res.exit_code == 0, res.output
    assert "CG-001" in res.stdout
