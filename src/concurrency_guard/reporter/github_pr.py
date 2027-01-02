"""Generate GitHub Pull Request Markdown reports for concurrency analysis."""

from __future__ import annotations

import difflib
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Optional

from concurrency_guard.scanner.ast_rules import ASTFinding


def generate_github_pr_markdown(
    file_path: Path,
    findings: list[ASTFinding],
    barrier_result: Optional[Mapping[str, Any]] = None,
    patched_code: Optional[str] = None,
    original_code: Optional[str] = None,
) -> str:
    """Generate a clean GitHub PR Markdown comment summarizing scan findings and proofs."""
    lines: list[str] = []

    if original_code is None and file_path.is_file():
        original_code = file_path.read_text(encoding="utf-8", errors="replace")

    has_violation = bool(findings or (barrier_result and barrier_result.get("invariant_violated")))

    # Title & summary badge
    if not has_violation:
        lines.append("## ✅ ConcurrencyGuard Verification Passed\n")
        lines.append(
            f"No concurrency race conditions or idempotency vulnerabilities were detected in `{file_path.name}`.\n"
        )
    else:
        lines.append("## 🚨 ConcurrencyGuard Verification Report\n")
        lines.append(
            f"Detected **{len(findings)}** concurrency / idempotency issue(s) in `{file_path.name}`.\n"
        )

    # Findings Table
    if findings:
        sorted_findings = sorted(findings, key=lambda item: (item.lineno, item.rule_id, item.function_name))
        lines.append("### 🔍 Detected Vulnerabilities\n")
        lines.append("| Rule ID | Location | Function | Issue | Suggested Fix |")
        lines.append("|:---|:---|:---|:---|:---|")
        for f in sorted_findings:
            clean_rule = f.rule_id.replace("|", "\\|").replace("`", "\\`")
            clean_fn = f.function_name.replace("|", "\\|").replace("`", "\\`")
            clean_message = " ".join(f.message.replace("|", "\\|").splitlines())
            clean_hint = " ".join(f.suggested_fix_hint.replace("|", "\\|").splitlines())
            lines.append(
                f"| `{clean_rule}` | `line {max(1, f.lineno)}` | `{clean_fn}` | {clean_message} | {clean_hint} |"
            )
        lines.append("")

    # Runtime Exploit Proof
    if barrier_result is not None:
        if barrier_result.get("invariant_violated"):
            lines.append("### 💥 Runtime Concurrency Exploit Proof\n")
            lines.append("> [!CAUTION]")
            lines.append("> **Invariant Violation Confirmed via `asyncio.Barrier` Synchronization!**")
            lines.append(f"> - **Concurrent Workers**: `{barrier_result.get('workers')}`")
            lines.append(f"> - **Initial State**: `${barrier_result.get('initial_balance')}`")
            lines.append(
                f"> - **Successful Concurrent Requests**: `{barrier_result.get('success_count')}`"
            )
            lines.append(
                f"> - **Final Resulting State**: `${barrier_result.get('final_balance')}`"
            )
            lines.append(
                ">\n> *Multiple concurrent requests bypassed balance validation due to an unlocked Read-Modify-Write race condition.*\n"
            )
        else:
            lines.append("### 🛡️ Runtime Concurrency Verification\n")
            lines.append("> [!NOTE]")
            lines.append("> **Invariant Preserved Under Barrier Stress!**")
            lines.append(f"> - **Concurrent Workers**: `{barrier_result.get('workers')}`")
            lines.append(
                f"> - **Successful Requests**: `{barrier_result.get('success_count')}`"
            )
            lines.append(f"> - **Final State**: `${barrier_result.get('final_balance')}`\n")

    # Collapsible LibCST Patch Diff
    if patched_code is not None and original_code is not None:
        norm_orig = original_code.replace("\r\n", "\n")
        norm_patched = patched_code.replace("\r\n", "\n")
        if norm_patched != norm_orig:
            diff_lines = list(
                difflib.unified_diff(
                    norm_orig.splitlines(keepends=True),
                    norm_patched.splitlines(keepends=True),
                    fromfile=str(file_path),
                    tofile=f"{file_path} (patched)",
                )
            )
            if diff_lines:
                diff_str = "".join(diff_lines)
                lines.append("<details>")
                lines.append("<summary>🔧 Deterministic LibCST Auto-Patch Diff</summary>\n")
                lines.append("```diff")
                lines.append(diff_str.rstrip())
                lines.append("```")
                lines.append("</details>\n")

    lines.append("---")
    lines.append(
        "*Deterministic verification by [ConcurrencyGuard](https://github.com/AyushkhatiDev/concurrency-guard)*"
    )

    return "\n".join(lines)
