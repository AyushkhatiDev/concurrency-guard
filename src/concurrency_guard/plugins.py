"""SDK for explicitly trusted, workspace-local Python rules."""
from __future__ import annotations

import hashlib
import importlib.util
import re
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Protocol

if TYPE_CHECKING:
    from concurrency_guard.engine import ParsedModule
    from concurrency_guard.scanner.ast_rules import ASTFinding


class CGuardRulePlugin(Protocol):
    rule_id: str
    severity: str
    cwe: str

    def check(self, module: ParsedModule) -> list[ASTFinding]: ...


class PluginError(ValueError):
    """A configured plugin cannot be loaded or executed."""


def load_plugins(root: Path, paths: list[str]) -> list[CGuardRulePlugin]:
    from concurrency_guard.sarif import RULE_REGISTRY

    root = root.resolve()
    result: list[CGuardRulePlugin] = []
    seen_paths: set[Path] = set()
    used_ids = set(RULE_REGISTRY)
    for relative in paths:
        if not isinstance(relative, str) or not relative.strip():
            raise PluginError(f"Failed to load rule plugin {relative!r}: plugin path must be a non-empty string")
        supplied = Path(relative)
        try:
            path = (root / supplied).resolve(strict=True)
            if supplied.is_absolute() or not path.is_relative_to(root) or not path.is_file() or path.suffix != ".py":
                raise PluginError("expected a workspace-relative Python file")
            if path in seen_paths:
                continue
            seen_paths.add(path)
            name = "_cguard_plugin_" + hashlib.sha256(str(path).encode()).hexdigest()
            spec = importlib.util.spec_from_file_location(name, path)
            if spec is None or spec.loader is None:
                raise PluginError("could not create a Python module spec")
            module = importlib.util.module_from_spec(spec)
            sys.modules[name] = module
            try:
                spec.loader.exec_module(module)
            finally:
                sys.modules.pop(name, None)
            if not hasattr(module, "PLUGIN"):
                raise PluginError("plugin module must export PLUGIN")
            plugin: CGuardRulePlugin = module.PLUGIN
            if (
                not isinstance(plugin.rule_id, str)
                or not re.fullmatch(r"[A-Z0-9][A-Z0-9_.-]{0,127}", plugin.rule_id)
                or plugin.rule_id in used_ids
            ):
                raise PluginError("invalid or duplicate rule_id")
            if not isinstance(plugin.severity, str) or plugin.severity not in {"HIGH", "MEDIUM", "LOW"}:
                raise PluginError("severity must be HIGH, MEDIUM, or LOW")
            if not isinstance(plugin.cwe, str) or not re.fullmatch(r"CWE-[1-9][0-9]*", plugin.cwe):
                raise PluginError("cwe must be a CWE identifier such as CWE-362")
            if not callable(plugin.check):
                raise PluginError("PLUGIN.check must be callable")
            used_ids.add(plugin.rule_id)
            result.append(plugin)
        except Exception as exc:
            raise PluginError(f"Failed to load rule plugin {relative!r}: {exc}") from exc
    return result
