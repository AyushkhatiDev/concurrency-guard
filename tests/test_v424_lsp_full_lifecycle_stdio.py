"""Full stdio lifecycle test for zero-dependency LanguageServer."""

from __future__ import annotations

from io import BytesIO

from concurrency_guard.lsp import LanguageServer, encode_message, inject_message, read_message


def test_lsp_full_stdio_lifecycle_handshake_and_exit() -> None:
    reader = BytesIO()
    writer = BytesIO()
    inject_message(reader, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"capabilities": {}}})
    inject_message(reader, {"jsonrpc": "2.0", "method": "initialized", "params": {}})
    inject_message(reader, {
        "jsonrpc": "2.0",
        "method": "textDocument/didOpen",
        "params": {"textDocument": {"uri": "file:///a.py", "version": 1, "text": "import time\nasync def f():\n    time.sleep(0.1)\n"}},
    })
    inject_message(reader, {"jsonrpc": "2.0", "id": 2, "method": "shutdown", "params": {}})
    inject_message(reader, {"jsonrpc": "2.0", "method": "exit", "params": {}})

    code = LanguageServer(reader, writer).run()
    assert code == 0

    writer.seek(0)
    messages = []
    while (msg := read_message(writer)) is not None:
        messages.append(msg)
    assert any(m.get("id") == 1 and "capabilities" in m.get("result", {}) for m in messages)
    assert any(m.get("method") == "textDocument/publishDiagnostics" for m in messages)
    assert encode_message({"jsonrpc": "2.0", "id": 1}).startswith(b"Content-Length:")
