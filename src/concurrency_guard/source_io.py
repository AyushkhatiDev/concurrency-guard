"""Read Python source using the interpreter's encoding rules."""

import io
import tokenize
from pathlib import Path


def read_python_source(path: Path) -> str:
    with tokenize.open(str(path)) as source:
        return source.read()


def read_patch_source(path: Path) -> tuple[str, str]:
    """Decode Python bytes for lossless patching, preserving physical line endings."""
    raw = path.read_bytes()
    encoding, _ = tokenize.detect_encoding(io.BytesIO(raw).readline)
    return raw.decode(encoding), encoding


def source_lines(text: str) -> list[str]:
    """Return Python physical lines, preserving form feeds and Unicode separators."""
    return text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
