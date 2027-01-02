"""Real-time incremental file watcher for ConcurrencyGuard.

Monitors Python files using os.stat mtime + SHA-256 digests, re-scanning
only modified files for near-instant feedback in the terminal.
"""

from __future__ import annotations

import hashlib
import os
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from concurrency_guard.config import CGuardConfig, load_cguard_config
from concurrency_guard.scanner.ast_rules import (
    ASTFinding,
    discover_python_files,
    load_yaml_rules,
    scan_source_code,
    sort_findings,
)
from concurrency_guard.scanner.suppression import SuppressionFilter
from concurrency_guard.source_io import read_python_source


@dataclass(frozen=True)
class FileSnapshot:
    """Snapshot of a file's modification state."""

    path: Path
    mtime_ns: int
    sha256: str
    size: int = 0


@dataclass
class WatchResult:
    """Result of a single watch cycle."""

    cycle: int
    scanned_files: int
    changed_files: int
    findings: list[ASTFinding]
    elapsed_ms: float
    errors: list[str] = field(default_factory=list)


def _compute_sha256(path: Path) -> str:
    """Compute SHA-256 hex digest of a file."""
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                h.update(chunk)
    except OSError:
        return ""
    return h.hexdigest()


def _snapshot_file(
    path: Path,
    previous: Optional[FileSnapshot] = None,
) -> Optional[FileSnapshot]:
    """Create a snapshot of a file's current state, skipping hashing if mtime and size match."""
    try:
        stat = os.stat(path)
    except OSError:
        return None
    if previous is not None and previous.mtime_ns == stat.st_mtime_ns and previous.size == stat.st_size:
        return previous
    sha = _compute_sha256(path)
    if not sha:
        return None
    return FileSnapshot(path=path, mtime_ns=stat.st_mtime_ns, sha256=sha, size=stat.st_size)


def _detect_changes(
    py_files: list[Path],
    previous: dict[Path, FileSnapshot],
) -> tuple[list[Path], dict[Path, FileSnapshot]]:
    """Detect which files have changed since the previous snapshot.

    Returns (changed_files, updated_snapshot_dict).
    """
    changed: list[Path] = []
    current: dict[Path, FileSnapshot] = {}

    for path in py_files:
        prev = previous.get(path)
        snap = _snapshot_file(path, previous=prev)
        if snap is None:
            continue
        current[path] = snap

        if prev is None:
            # New file
            changed.append(path)
        elif prev.sha256 != snap.sha256:
            # Modified file
            changed.append(path)

    return changed, current


def _scan_files(
    files: list[Path],
    config: Optional[CGuardConfig] = None,
    custom_rules: Optional[list[dict[str, Any]]] = None,
) -> tuple[list[ASTFinding], list[str]]:
    """Scan a list of files and return (findings, errors)."""
    findings: list[ASTFinding] = []
    errors: list[str] = []

    for path in files:
        try:
            source = read_python_source(path)
        except (OSError, UnicodeError, SyntaxError) as err:
            errors.append(f"Could not read {path}: {err}")
            continue

        try:
            file_findings = scan_source_code(
                source,
                filename=str(path),
                custom_rules=custom_rules,
                config=config,
            )
            suppressions = SuppressionFilter()
            suppressions.parse_source(source, filepath=path)
            active = suppressions.filter_findings(file_findings, file_path=path)
            if config is not None:
                root_dir = config.config_source.parent if config.config_source else None
                active = [
                    f
                    for f in active
                    if config.is_rule_enabled(f.rule_id, file_path=path, root_dir=root_dir)
                ]
            findings.extend(active)
        except SyntaxError as err:
            errors.append(f"Syntax error in {path} at line {err.lineno}: {err.msg}")
        except Exception as err:  # noqa: BLE001
            errors.append(f"Scan error in {path}: {err}")

    return findings, errors


def _format_terminal_output(
    result: WatchResult,
    *,
    colorize: bool = True,
) -> str:
    """Format a watch cycle result for terminal display."""
    lines: list[str] = []

    timestamp = time.strftime("%H:%M:%S")
    header = f"[{timestamp}] Cycle #{result.cycle}: scanned {result.scanned_files} file(s), {result.changed_files} changed ({result.elapsed_ms:.0f}ms)"

    if colorize:
        lines.append(f"\033[1;36m{header}\033[0m")
    else:
        lines.append(header)

    if result.errors:
        for err in result.errors:
            if colorize:
                lines.append(f"  \033[33m⚠ {err}\033[0m")
            else:
                lines.append(f"  ⚠ {err}")

    if result.findings:
        for f in result.findings:
            severity = "ERROR" if (f.confidence or "HIGH").upper() == "HIGH" else "WARN "
            line = f"  [{f.rule_id}] {severity} {f.filename}:{f.lineno} {f.function_name}: {f.message}"
            if colorize:
                color = "\033[1;31m" if severity.startswith("E") else "\033[1;33m"
                lines.append(f"  {color}[{f.rule_id}]\033[0m {f.filename}:{f.lineno} {f.function_name}: {f.message}")
            else:
                lines.append(line)

        summary = f"  Found {len(result.findings)} issue(s)"
        if colorize:
            lines.append(f"\033[1;31m{summary}\033[0m")
        else:
            lines.append(summary)
    elif result.errors:
        lines.append("  Scan incomplete. See errors above.")
    else:
        summary = "  ✔ No concurrency issues found"
        if colorize:
            lines.append(f"\033[1;32m{summary}\033[0m")
        else:
            lines.append(summary)

    return "\n".join(lines)


def watch_project(
    path: Path,
    *,
    interval: float = 0.5,
    max_cycles: Optional[int] = None,
    once: bool = False,
    auto_fix: bool = False,
    config: Optional[CGuardConfig] = None,
    output_stream: Any = None,
    colorize: Optional[bool] = None,
) -> list[WatchResult]:
    """Run the file watcher loop.

    Args:
        path: Directory or file to watch.
        interval: Polling interval in seconds.
        max_cycles: Maximum number of cycles (None = infinite).
        once: If True, run exactly one cycle and exit.
        auto_fix: If True, apply LibCST fixes on changed files.
        config: Optional CGuardConfig for rule/exclusion settings.
        output_stream: Stream for output (defaults to sys.stderr).
        colorize: Whether to use ANSI colors (auto-detect if None).

    Returns:
        List of WatchResult for each completed cycle.
    """
    if isinstance(interval, bool) or not 0 <= interval < float("inf"):
        raise ValueError("Polling interval must be finite and non-negative")
    if max_cycles is not None and (isinstance(max_cycles, bool) or max_cycles < 1):
        raise ValueError("Maximum cycles must be positive")
    if once:
        max_cycles = 1

    out = output_stream or sys.stderr
    if colorize is None:
        colorize = hasattr(out, "isatty") and out.isatty()

    if config is None:
        config = load_cguard_config(start_path=path)

    custom_rules: Optional[list[dict[str, Any]]] = None
    if config.rules_file:
        cfg_root = config.config_source.parent if config.config_source else (path if path.is_dir() else path.parent)
        rules_path = cfg_root / config.rules_file
        if rules_path.is_file():
            try:
                custom_rules = load_yaml_rules(rules_path)
            except (OSError, ValueError):
                custom_rules = None

    snapshots: dict[Path, FileSnapshot] = {}
    results: list[WatchResult] = []
    cycle = 0

    while True:
        cycle += 1
        start = time.perf_counter()

        py_files = discover_python_files(path, config=config)

        if cycle == 1:
            # First cycle: scan all files
            changed_files = py_files
            removed_files: set[Path] = set()
            # Build initial snapshots
            for f in py_files:
                snap = _snapshot_file(f)
                if snap is not None:
                    snapshots[f] = snap
        else:
            prev_paths = set(snapshots)
            changed_files, snapshots = _detect_changes(py_files, snapshots)
            removed_files = prev_paths - set(snapshots)

        if not changed_files and not removed_files and cycle > 1:
            # No changes detected, skip scan
            elapsed = (time.perf_counter() - start) * 1000
            if max_cycles is not None and cycle >= max_cycles:
                break
            time.sleep(interval)
            continue

        findings, errors = _scan_files(changed_files, config=config, custom_rules=custom_rules)

        if auto_fix and findings:
            from concurrency_guard.patcher.cst_fixer import fix_file

            selected: dict[Path, set[str]] = {}
            for finding in findings:
                selected.setdefault(Path(finding.filename), set()).add(finding.rule_id)
            fixed_paths: set[Path] = set()
            for changed_path, rule_ids in selected.items():
                try:
                    fix_res = fix_file(changed_path, rules=rule_ids, dry_run=False, write_to_disk=True)
                    if fix_res.modified:
                        fixed_paths.add(changed_path)
                    refreshed = _snapshot_file(changed_path)
                    if refreshed is not None:
                        snapshots[changed_path] = refreshed
                except Exception as err:  # noqa: BLE001
                    errors.append(f"Auto-fix error in {changed_path}: {err}")
            if fixed_paths:
                fixed_strs = {str(p) for p in fixed_paths}
                remaining = [f for f in findings if f.filename not in fixed_strs]
                rescanned, rescan_errors = _scan_files(sorted(fixed_paths), config=config, custom_rules=custom_rules)
                findings = sort_findings(remaining + rescanned)
                errors.extend(rescan_errors)

        elapsed = (time.perf_counter() - start) * 1000

        result = WatchResult(
            cycle=cycle,
            scanned_files=len(py_files),
            changed_files=len(changed_files),
            findings=findings,
            elapsed_ms=elapsed,
            errors=errors,
        )
        results.append(result)

        output_text = _format_terminal_output(result, colorize=colorize)
        out.write(output_text + "\n")
        if hasattr(out, "flush"):
            out.flush()

        if max_cycles is not None and cycle >= max_cycles:
            break

        time.sleep(interval)

    return results


__all__ = [
    "FileSnapshot",
    "WatchResult",
    "watch_project",
]
