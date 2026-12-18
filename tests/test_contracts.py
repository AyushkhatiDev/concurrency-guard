"""Project-specific third-party registration APIs."""
from pathlib import Path

import pytest

from concurrency_guard.config import CGuardConfig, parse_toml_config
from concurrency_guard.sarif import findings_to_sarif
from concurrency_guard.scanner.ast_rules import scan_file, scan_source_code


@pytest.mark.parametrize(("position", "call"), [(1, 'sdk.bind("go", fn)'), ("handler", "sdk.bind(handler=fn)")])
def test_custom_contract(tmp_path: Path, position: object, call: str) -> None:
    file = tmp_path / "pyproject.toml"
    file.write_text(f'[tool.cguard.sync_callbacks]\n"vendor.bind" = {position!r}\n')
    cfg = parse_toml_config(file)
    source = f"import vendor as sdk\nasync def fn(): pass\n{call}"
    assert not scan_source_code(source)
    finding, = scan_source_code(source, config=cfg)
    assert finding.rule_id == "CG-041"
    assert [step.line for step in finding.evidence] == [2, 3]
    assert cfg.deterministic_hash() != CGuardConfig().deterministic_hash()


@pytest.mark.parametrize("setting", ["true", "-1", "64", '""', '"bad.name"', "[]"])
def test_invalid_selector(tmp_path: Path, setting: str) -> None:
    path = tmp_path / "pyproject.toml"
    path.write_text(f'[tool.cguard.sync_callbacks]\n"vendor.bind" = {setting}\n')
    with pytest.raises(ValueError, match="sync_callbacks"):
        parse_toml_config(path)


def test_hook_codeflow() -> None:
    source = "import atexit\nasync def cleanup(): pass\natexit.register(cleanup)"
    finding, = scan_source_code(source)
    result, = findings_to_sarif([finding])["runs"][0]["results"]
    assert result["ruleId"] == "CG-041"
    assert len(result["codeFlows"][0]["threadFlows"][0]["locations"]) == 2


def test_ignored_hook(tmp_path: Path) -> None:
    path = tmp_path / "hooks.py"
    path.write_text("import atexit\nasync def done(): pass\natexit.register(done)  # cguard: ignore[CG-041]\n")
    assert not scan_file(path)
