"""Regression tests for v4.19.0 watch, LSP, executive report, SARIF, and CLI fixes."""

from __future__ import annotations

import io
import json
from pathlib import Path
from unittest.mock import patch

from typer.testing import CliRunner

from concurrency_guard.cli import app
from concurrency_guard.lsp import (
    _uri_to_filepath,
    create_test_server,
    read_message,
)
from concurrency_guard.report import CWE_DESCRIPTIONS, compute_audit_metrics, render_html_report
from concurrency_guard.sarif import RULE_REGISTRY, findings_to_sarif, get_rule_metadata
from concurrency_guard.scanner.ast_rules import ASTFinding, EvidenceStep
from concurrency_guard.watch import watch_project

runner = CliRunner()


def test_watch_skips_sha256_recomputation_when_mtime_and_size_unchanged(tmp_path: Path) -> None:
    target = tmp_path / "svc.py"
    target.write_text("x = 1\n", encoding="utf-8")

    stream = io.StringIO()
    calls = 0

    from concurrency_guard import watch as watch_mod

    orig_sha = watch_mod._compute_sha256

    def counting_sha(p: Path) -> str:
        nonlocal calls
        calls += 1
        return orig_sha(p)

    with patch("concurrency_guard.watch._compute_sha256", side_effect=counting_sha):
        results = watch_project(tmp_path, interval=0.0, max_cycles=2, output_stream=stream, colorize=False)

    assert len(results) == 1
    assert calls == 1  # Cycle 2 reused cached FileSnapshot via st_mtime_ns + st_size


def test_lsp_applies_workspace_config_and_decodes_windows_uris(tmp_path: Path) -> None:
    assert _uri_to_filepath("file:///C:/Users/dev/app.py") == "C:/Users/dev/app.py"
    assert _uri_to_filepath("file:///tmp/app.py") == "/tmp/app.py"

    (tmp_path / ".cguard.toml").write_text('ignore = ["CG-025"]\n', encoding="utf-8")
    target = tmp_path / "app.py"
    code = "import time\nasync def slow():\n    time.sleep(1)\n"
    target.write_text(code, encoding="utf-8")

    server, _reader, writer = create_test_server()
    server.handle_message({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {"processId": 1, "rootUri": tmp_path.as_uri(), "capabilities": {}},
    })
    writer.seek(0)
    writer.truncate()

    server.handle_message({
        "jsonrpc": "2.0",
        "method": "textDocument/didOpen",
        "params": {
            "textDocument": {
                "uri": target.as_uri(),
                "languageId": "python",
                "version": 1,
                "text": code,
            }
        },
    })
    writer.seek(0)
    _ = read_message(writer)
    # Since initialize set rootUri with ignore = ["CG-025"], untitled URI also honors it
    writer.seek(0)
    writer.truncate()
    server.handle_message({
        "jsonrpc": "2.0",
        "method": "textDocument/didOpen",
        "params": {
            "textDocument": {
                "uri": "untitled:Untitled-1",
                "languageId": "python",
                "version": 1,
                "text": code,
            }
        },
    })
    writer.seek(0)
    msg = read_message(writer)
    assert msg is not None
    assert msg["params"]["diagnostics"] == []


def test_report_cwe_descriptions_and_pep263_snippet(tmp_path: Path) -> None:
    for expected_cwe in ("CWE-362", "CWE-367", "CWE-377", "CWE-664", "CWE-672", "CWE-252"):
        assert expected_cwe in CWE_DESCRIPTIONS

    latin_py = tmp_path / "latin.py"
    latin_py.write_bytes(b"# -*- coding: latin-1 -*-\n# caf\xe9\nasync def f(): pass\n")
    finding = ASTFinding(
        rule_id="CG-001",
        filename=str(latin_py),
        lineno=3,
        function_name="f",
        message="msg",
        suggested_fix_hint="hint",
    )
    metrics = compute_audit_metrics([finding], scanned_files=[latin_py])
    rendered = render_html_report(metrics, [finding], scanned_files=[latin_py])
    assert "café" in rendered


def test_sarif_deep_copy_and_evidence_clamping() -> None:
    meta = get_rule_metadata("CG-001")
    meta["properties"]["tags"].append("mutated-only-in-copy")
    assert "mutated-only-in-copy" not in RULE_REGISTRY["CG-001"]["properties"]["tags"]

    finding = ASTFinding(
        rule_id="CG-031",
        filename="",
        lineno=1,
        function_name="f",
        message="shared",
        suggested_fix_hint="split",
        evidence=[EvidenceStep(file="", line=0, column=-2, message="origin")],
    )
    sarif_doc = findings_to_sarif([finding])
    res = sarif_doc["runs"][0]["results"][0]
    assert res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "<unknown>"
    ev_region = res["codeFlows"][0]["threadFlows"][0]["locations"][0]["location"]["physicalLocation"]["region"]
    assert ev_region["startLine"] == 1
    assert ev_region["startColumn"] == 1


def test_cli_report_infers_markdown_and_json_from_output_suffix(tmp_path: Path) -> None:
    sample = tmp_path / "app.py"
    sample.write_text("import time\nasync def slow():\n    time.sleep(1)\n", encoding="utf-8")

    out_md = tmp_path / "audit.md"
    res_md = runner.invoke(app, ["report", str(sample), "--output", str(out_md)])
    assert res_md.exit_code == 0
    assert "# 🛡️ ConcurrencyGuard Executive Concurrency Audit Report" in out_md.read_text(encoding="utf-8")

    out_json = tmp_path / "audit.json"
    res_json = runner.invoke(app, ["report", str(sample), "--output", str(out_json)])
    assert res_json.exit_code == 0
    parsed = json.loads(out_json.read_text(encoding="utf-8"))
    assert parsed["total_findings"] >= 1
