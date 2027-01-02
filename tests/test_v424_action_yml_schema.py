"""Contract validation test for GitHub composite action.yml metadata."""

from __future__ import annotations

from pathlib import Path

import yaml


def test_action_yml_defines_expected_inputs_and_composite_steps() -> None:
    action_path = Path(__file__).resolve().parent.parent / "action.yml"
    doc = yaml.safe_load(action_path.read_text(encoding="utf-8"))
    assert isinstance(doc, dict)
    assert doc["runs"]["using"] == "composite"
    assert set(doc["inputs"]) >= {"path", "report-file", "output"}
    assert any("cguard scan" in step.get("run", "") for step in doc["runs"]["steps"])
