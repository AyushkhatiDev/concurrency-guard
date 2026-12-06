from __future__ import annotations

from pathlib import Path


def test_resolve_time_module_aliases() -> None:
    from concurrency_guard.scanner.ast_rules import scan_source_code

    source = 'import time as t\nasync def f(): t.sleep(1)'
    assert "CG-025" in {item.rule_id for item in scan_source_code(source)}
