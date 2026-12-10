from pathlib import Path

import pytest

from concurrency_guard.cache.manager import compute_cache_key, dict_to_finding


def test_cache_component_boundaries() -> None:
    assert compute_cache_key(b"a1", "2", "rules") != compute_cache_key(b"a", "12", "rules")
