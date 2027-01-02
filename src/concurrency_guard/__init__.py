"""Concurrency Guard package."""

import sys

__version__ = "4.22.0"

# Register alias 'cguard' pointing to this package
sys.modules.setdefault("cguard", sys.modules[__name__])

from concurrency_guard import (
    async_rules,
    atomic_io,
    baseline,
    call_graph,
    cfg,
    config,
    diff_scope,
    engine,
    explain,
    gh_review,
    lsp,
    patcher,
    plugins,
    project_graph,
    report,
    reporter,
    runner,
    sarif,
    scenarios,
    shared_state,
    simulator,
    source_io,
    watch,
)
from concurrency_guard.scanner import ast_rules, suppression, taint_tracker

sys.modules.setdefault("cguard.async_rules", async_rules)
sys.modules.setdefault("cguard.ast_rules", ast_rules)
sys.modules.setdefault("cguard.atomic_io", atomic_io)
sys.modules.setdefault("cguard.cfg", cfg)
sys.modules.setdefault("cguard.sarif", sarif)
sys.modules.setdefault("cguard.call_graph", call_graph)
sys.modules.setdefault("cguard.config", config)
sys.modules.setdefault("cguard.diff_scope", diff_scope)
sys.modules.setdefault("cguard.baseline", baseline)
sys.modules.setdefault("cguard.explain", explain)
sys.modules.setdefault("cguard.patcher", patcher)
sys.modules.setdefault("cguard.plugins", plugins)
sys.modules.setdefault("cguard.reporter", reporter)
sys.modules.setdefault("cguard.runner", runner)
sys.modules.setdefault("cguard.scenarios", scenarios)
sys.modules.setdefault("cguard.shared_state", shared_state)
sys.modules.setdefault("cguard.simulator", simulator)
sys.modules.setdefault("cguard.source_io", source_io)
sys.modules.setdefault("cguard.suppression", suppression)
sys.modules.setdefault("cguard.taint_tracker", taint_tracker)
sys.modules.setdefault("cguard.gh_review", gh_review)
sys.modules.setdefault("cguard.lsp", lsp)
sys.modules.setdefault("cguard.watch", watch)
sys.modules.setdefault("cguard.project_graph", project_graph)
sys.modules.setdefault("cguard.engine", engine)
sys.modules.setdefault("cguard.report", report)
cguard_module = sys.modules.get("cguard")
if cguard_module is not None:
    setattr(cguard_module, "async_rules", async_rules)  # noqa: B010
    setattr(cguard_module, "ast_rules", ast_rules)  # noqa: B010
    setattr(cguard_module, "atomic_io", atomic_io)  # noqa: B010
    setattr(cguard_module, "cfg", cfg)  # noqa: B010
    setattr(cguard_module, "sarif", sarif)  # noqa: B010
    setattr(cguard_module, "call_graph", call_graph)  # noqa: B010
    setattr(cguard_module, "config", config)  # noqa: B010
    setattr(cguard_module, "diff_scope", diff_scope)  # noqa: B010
    setattr(cguard_module, "baseline", baseline)  # noqa: B010
    setattr(cguard_module, "explain", explain)  # noqa: B010
    setattr(cguard_module, "patcher", patcher)  # noqa: B010
    setattr(cguard_module, "plugins", plugins)  # noqa: B010
    setattr(cguard_module, "reporter", reporter)  # noqa: B010
    setattr(cguard_module, "runner", runner)  # noqa: B010
    setattr(cguard_module, "scenarios", scenarios)  # noqa: B010
    setattr(cguard_module, "shared_state", shared_state)  # noqa: B010
    setattr(cguard_module, "simulator", simulator)  # noqa: B010
    setattr(cguard_module, "source_io", source_io)  # noqa: B010
    setattr(cguard_module, "suppression", suppression)  # noqa: B010
    setattr(cguard_module, "taint_tracker", taint_tracker)  # noqa: B010
    setattr(cguard_module, "gh_review", gh_review)  # noqa: B010
    setattr(cguard_module, "lsp", lsp)  # noqa: B010
    setattr(cguard_module, "watch", watch)  # noqa: B010
    setattr(cguard_module, "project_graph", project_graph)  # noqa: B010
    setattr(cguard_module, "engine", engine)  # noqa: B010
    setattr(cguard_module, "report", report)  # noqa: B010


