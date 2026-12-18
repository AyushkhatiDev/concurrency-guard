"""Offline examples cannot expand workspace access or disclose values."""
import json
from pathlib import Path

import pytest

from concurrency_guard.config import CGuardConfig
from concurrency_guard.scenarios import load_examples


def sample(tmp_path: Path, **kwargs: object) -> Path:
    file = tmp_path / "examples.json"
    entry = {"file": "service.py", "function": "Worker.run", **kwargs}
    file.write_text(json.dumps({"version": 1, "inputs": [entry]}))
    return file


@pytest.mark.parametrize("value", [[], ["a"] * 33, ["a" * 129], [{}], [[]], [float("inf")], "private"])
def test_invalid_values(tmp_path: Path, value: object) -> None:
    with pytest.raises(ValueError, match="Invalid runtime") as err:
        load_examples(sample(tmp_path, parameters={"key": value}), tmp_path)
    assert "private" not in str(err.value)


@pytest.mark.parametrize("path", ["../other.py", "/other.py", "", 42])
def test_invalid_path(tmp_path: Path, path: object) -> None:
    with pytest.raises(ValueError):
        load_examples(sample(tmp_path, file=path), tmp_path)


def test_symlink_boundary(tmp_path: Path) -> None:
    (tmp_path / "outside").symlink_to(tmp_path.parent, target_is_directory=True)
    with pytest.raises(ValueError):
        load_examples(sample(tmp_path, file="outside/file.py"), tmp_path)


@pytest.mark.parametrize("local", [
    {"line": 0, "name": "key", "values": ["run"]},
    {"line": True, "name": "key", "values": ["run"]},
    {"line": 2, "name": "key()", "values": ["run"]},
    {"line": 1, "name": "key", "values": []},
])
def test_local_validation(tmp_path: Path, local: object) -> None:
    with pytest.raises(ValueError):
        load_examples(sample(tmp_path, locals=[local]), tmp_path)


def test_cache_partition(tmp_path: Path) -> None:
    cfg = CGuardConfig()
    standard = cfg.deterministic_hash()
    cfg.review_dispatch = True
    review = cfg.deterministic_hash()
    cfg.runtime_examples = load_examples(sample(tmp_path, cli={"key": ["private"]}), tmp_path)
    assert "private" not in repr(cfg)
    assert len({standard, review, cfg.deterministic_hash()}) == 3


@pytest.mark.parametrize("targets", [[], ["unknown.call"], [False], ["asyncio.run"] * 33])
def test_bad_mutation(tmp_path: Path, targets: object) -> None:
    entry = {"name": "d", "line": 3, "key": "go", "targets": targets}
    with pytest.raises(ValueError):
        load_examples(sample(tmp_path, mutations=[entry]), tmp_path)
