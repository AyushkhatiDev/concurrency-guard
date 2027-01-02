"""Regression tests for invalid UTF-8 GITHUB_EVENT_PATH and API timeout in gh_review."""

from __future__ import annotations

import io
from pathlib import Path
from unittest.mock import patch

import pytest

from concurrency_guard.gh_review import detect_github_environment, github_api_request


def test_detect_github_environment_tolerates_non_utf8_event_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bad_event = tmp_path / "event.json"
    bad_event.write_bytes(b"\xff\xfe{}")
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(bad_event))
    monkeypatch.delenv("GITHUB_PR_NUMBER", raising=False)
    monkeypatch.delenv("PR_NUMBER", raising=False)
    monkeypatch.delenv("GITHUB_REF", raising=False)

    env = detect_github_environment()
    assert env["pr_number"] is None


def test_github_api_request_sets_explicit_timeout() -> None:
    class _FakeResp(io.BytesIO):
        def __init__(self, initial_bytes: bytes) -> None:
            super().__init__(initial_bytes)
            self.headers: dict[str, str] = {"Content-Type": "application/json"}

    with patch("urllib.request.urlopen", return_value=_FakeResp(b'{"ok": true}')) as mock_open:
        data = github_api_request("/repos/o/r/pulls/1", token="tok")
    assert data == {"ok": True}
    assert mock_open.call_args.kwargs.get("timeout") == 30
