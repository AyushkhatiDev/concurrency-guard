"""Regression tests for LSP workspaceFolders root fallback."""

from __future__ import annotations

from pathlib import Path

from concurrency_guard.lsp import create_test_server


def test_lsp_initialize_uses_workspace_folders_when_root_uri_omitted(tmp_path: Path) -> None:
    server, _reader, _writer = create_test_server()
    server.handle_message({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "processId": 1,
            "workspaceFolders": [{"uri": tmp_path.as_uri(), "name": "repo"}],
            "capabilities": {},
        },
    })
    assert server._workspace_root == tmp_path
