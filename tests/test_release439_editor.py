from io import BytesIO

from concurrency_guard.lsp import LanguageServer, read_message


def test_invalid_version_cannot_poison_next_editor_update() -> None:
    output = BytesIO()
    server = LanguageServer(BytesIO(), output)
    server.handle_message({"method": "textDocument/didOpen", "params": {"textDocument": {"uri": "file:///x.py", "text": "", "version": "bad"}}})
    assert not output.getvalue()
    server.handle_message({"method": "textDocument/didChange", "params": {"textDocument": {"uri": "file:///x.py", "version": 2}, "contentChanges": [{"text": "pass"}]}})
    output.seek(0)
    msg = read_message(output)
    assert msg and msg["method"] == "textDocument/publishDiagnostics"


def test_null_id_request_receives_method_error() -> None:
    output = BytesIO()
    LanguageServer(BytesIO(), output).handle_message({"id": None, "method": "unknown"})
    output.seek(0)
    msg = read_message(output)
    assert msg and msg["id"] is None and msg["error"]["code"] == -32601


def test_shutdown_rejects_new_requests() -> None:
    output = BytesIO()
    server = LanguageServer(BytesIO(), output)
    server.handle_message({"id": 1, "method": "shutdown"})
    server.handle_message({"id": 2, "method": "initialize"})
    output.seek(0)
    read_message(output)
    msg = read_message(output)
    assert msg and msg["error"]["code"] == -32600


def test_editor_physical_line_boundaries() -> None:
    from concurrency_guard.source_io import source_lines

    assert source_lines("a\fb\r\nc\u2028d\re") == ["a\fb", "c\u2028d", "e"]
