"""Regression tests for LSP didSave opening untracked URI document state."""

from __future__ import annotations

from concurrency_guard.lsp import create_test_server


def test_lsp_did_save_opens_untracked_uri_before_code_action() -> None:
    server, _reader, _writer = create_test_server()
    uri = "file:///unopened.py"
    code = "import time\nasync def run() -> None:\n    time.sleep(0.1)\n"
    server.handle_message({
        "jsonrpc": "2.0",
        "method": "textDocument/didSave",
        "params": {"textDocument": {"uri": uri}, "text": code},
    })
    doc = server._documents.get(uri)
    assert doc is not None
    assert doc.content == code
