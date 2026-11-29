import codecs
from pathlib import Path

import pytest

from concurrency_guard.source_io import read_python_source


def test_utf8_bom_source(tmp_path: Path) -> None:
    path = tmp_path / "module.py"
    path.write_bytes(codecs.BOM_UTF8 + b"answer = 42\n")
    assert read_python_source(path) == "answer = 42\n"


def test_conflicting_bom_and_cookie(tmp_path: Path) -> None:
    path = tmp_path / "module.py"
    path.write_bytes(codecs.BOM_UTF8 + b"# coding: latin-1\n")
    with pytest.raises(SyntaxError):
        read_python_source(path)
