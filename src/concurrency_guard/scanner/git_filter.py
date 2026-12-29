"""Git-diff aware file filtering for changed-only scans."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path
from typing import Optional


def get_changed_python_files(
    repo_root: Path,
    base_ref: Optional[str] = None,
) -> set[Path]:
    """Return set of modified/added Python files using git."""
    changed: set[Path] = set()
    resolved_scope = repo_root.resolve()
    directory = resolved_scope if resolved_scope.is_dir() else resolved_scope.parent


    def run_git(*args: str) -> bytes | None:
        try:
            result = subprocess.run(
                ["git", *args], cwd=directory, capture_output=True, check=False,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        return result.stdout if result.returncode == 0 else None

    root = run_git("rev-parse", "--show-toplevel")
    if root is None:
        raise ValueError("Changed-file selection requires a Git working tree")
    git_root = Path(os.fsdecode(root.removesuffix(b"\n")))
    directory = git_root
    diff = ("diff", "--name-only", "-z", "--diff-filter=ACMRTUXB")

    outputs = [
        run_git(*diff, "HEAD", "--"),
        run_git("diff", "--cached", "--name-only", "-z", "--diff-filter=ACMRTUXB", "--"),
        run_git("ls-files", "--others", "--exclude-standard", "-z", "--"),
    ]
    if base_ref:
        resolved_ref = run_git("rev-parse", "--verify", "--end-of-options", f"{base_ref}^{{commit}}")
        if resolved_ref is None:
            raise ValueError(f"Unknown Git base revision: {base_ref}")
        revision = resolved_ref.decode("ascii").strip()
        committed = run_git(*diff, f"{revision}...HEAD", "--")
        outputs.append(committed if committed is not None else run_git(*diff, revision, "--"))

    for output in outputs:
        for name in (output or b"").split(b"\0"):
            if name.endswith(b".py"):
                path = git_root / os.fsdecode(name)
                if not path.is_symlink() and path.is_file():
                    resolved_file = path.resolve()
                    if resolved_scope.is_dir() and not resolved_file.is_relative_to(resolved_scope):
                        continue
                    changed.add(resolved_file)
    return changed
