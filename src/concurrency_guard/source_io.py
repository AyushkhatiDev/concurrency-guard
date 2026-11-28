"""Read Python source using the interpreter's encoding rules."""

import tokenize
from pathlib import Path


def read_python_source(path: Path) -> str:
    with tokenize.open(str(path)) as source:
        return source.read()
