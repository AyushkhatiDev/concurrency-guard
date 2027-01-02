"""Parse-Once IR & Parallel Multi-Core Scanner Engine.

Implements lightweight ParsedModule IR so every .py file is read and parsed via
ast.parse() exactly once per scan, sharing the parsed AST across
ProjectSymbolGraph, taint tracking, and rule visitors.
"""

from __future__ import annotations

import ast
import concurrent.futures
import hashlib
import logging
import os
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Optional, Union

from concurrency_guard.plugins import PluginError, load_plugins
from concurrency_guard.project_graph import ProjectSymbolGraph
from concurrency_guard.scanner.ast_rules import (
    ASTFinding,
    discover_python_files,
    scan_file,
    sort_findings,
)
from concurrency_guard.scanner.call_graph import build_call_graph
from concurrency_guard.scanner.suppression import SuppressionFilter
from concurrency_guard.scanner.taint_tracker import find_tainted_shared_state_mutations
from concurrency_guard.source_io import read_python_source


@dataclass(frozen=True)
class ParsedModule:
    """Lightweight Intermediate Representation of a parsed Python source file."""

    path: Path
    source: str
    tree: ast.Module
    sha256: str

    @classmethod
    def from_file(cls, path: Path) -> Optional[ParsedModule]:
        """Read and parse a file from disk into a ParsedModule, or return None on error."""
        try:
            resolved = path.resolve()
            source = read_python_source(resolved)
            tree = ast.parse(source, filename=str(resolved))
            # Recursive visitors use multiple Python frames per AST level.
            level: list[ast.AST] = [tree]
            for _depth in range(128):
                level = [child for node in level for child in ast.iter_child_nodes(node)]
                if not level:
                    break
            else:
                logging.getLogger(__name__).warning("Skipping %s: AST nesting exceeds analysis budget", path)
                return None
            digest = hashlib.sha256(source.encode("utf-8")).hexdigest()
            return cls(path=resolved, source=source, tree=tree, sha256=digest)
        except (OSError, UnicodeError, RecursionError, SyntaxError, ValueError) as error:
            logging.getLogger(__name__).warning("Skipping %s during analysis (%s)", path, type(error).__name__)
            return None

    @classmethod
    def from_source(cls, source: str, path: Union[Path, str] = "<memory>") -> ParsedModule:
        """Parse source code string into a ParsedModule."""
        p = Path(path).resolve() if path and path != "<memory>" else Path("<memory>")
        tree = ast.parse(source, filename=str(path or "<memory>"))
        digest = hashlib.sha256(source.encode("utf-8", errors="surrogatepass")).hexdigest()
        return cls(path=p, source=source, tree=tree, sha256=digest)


def parse_module(path: Path) -> Optional[ParsedModule]:
    """Parse a single file into a ParsedModule."""
    return ParsedModule.from_file(path)


def parse_modules_parallel(
    file_paths: list[Path],
    max_workers: Optional[int] = None,
) -> dict[Path, ParsedModule]:
    """Parse a list of Python files into ParsedModule objects.

    Uses ThreadPoolExecutor when file_paths > 20 or when max_workers > 1,
    reusing ast.parse() across all consumers.
    """
    effective_workers = max_workers if (max_workers is not None and max_workers > 0) else (os.cpu_count() or 4)
    results: dict[Path, ParsedModule] = {}

    if len(file_paths) > 20 and effective_workers > 1:
        with concurrent.futures.ThreadPoolExecutor(max_workers=effective_workers) as executor:
            futures = {executor.submit(ParsedModule.from_file, p): p for p in file_paths}
            for future in concurrent.futures.as_completed(futures):
                pm = future.result()
                if pm is not None:
                    results[pm.path] = pm
    else:
        for p in file_paths:
            pm = ParsedModule.from_file(p)
            if pm is not None:
                results[pm.path] = pm

    return results


def scan_project_parallel(
    file_paths: list[Path],
    roots: Optional[list[Path]] = None,
    custom_rules: Optional[list[dict[str, Any]]] = None,
    cache_manager: Optional[Any] = None,
    suppression_filter: Optional[SuppressionFilter] = None,
    workers: Optional[int] = None,
    jobs: Optional[int] = None,
    config: Optional[Any] = None,
    cross_file: bool = True,
    parsed_modules: Optional[dict[Path, ParsedModule]] = None,
    project_graph: Optional[ProjectSymbolGraph] = None,
) -> list[ASTFinding]:
    """Scan files using parse-once IR and multi-core parallel execution.

    Auto-enables parallel processing when scanning > 20 files. Always guarantees
    deterministic output ordering sorted by (file_path, line, rule_id).
    """

    active_filter = suppression_filter or SuppressionFilter()

    # Determine worker count
    num_jobs = jobs if jobs is not None else workers
    if num_jobs is not None:
        effective_jobs = max(1, num_jobs)
    elif len(file_paths) > 20:
        effective_jobs = os.cpu_count() or 4
    else:
        effective_jobs = 1

    # Preserve discovery order while preventing duplicate scans for resolved aliases/symlinks.
    deduped_paths: list[Path] = []
    seen_resolved: set[Path] = set()
    for p in file_paths:
        rp = p.resolve()
        if rp not in seen_resolved:
            seen_resolved.add(rp)
            deduped_paths.append(p)
    file_paths = deduped_paths

    # Step 1: Parse-Once IR
    if parsed_modules is None:
        modules_map = parse_modules_parallel(
            file_paths,
            max_workers=max(1, effective_jobs),
        )
    else:
        normalized_parsed = {
            (k.resolve() if str(k) != "<memory>" else k): v for k, v in parsed_modules.items()
        }
        missing = [p for p in file_paths if p not in normalized_parsed and p.resolve() not in normalized_parsed]
        modules_map = {**normalized_parsed, **parse_modules_parallel(missing, max_workers=effective_jobs)}

    file_paths = [p for p in file_paths if p in modules_map or p.resolve() in modules_map]

    plugins = []
    if config is not None and getattr(config, "allow_plugins", False) and config.plugins:
        config_path = config.config_source
        plugin_root = config_path.parent if config_path is not None else (roots or [Path.cwd()])[0]
        plugins = load_plugins(plugin_root, config.plugins)

    # Step 2: Build Cross-File Project Symbol Graph with pre-parsed ASTs
    effective_cross_file = cross_file if cross_file is not None else getattr(config, "cross_file", True)
    if not effective_cross_file:
        project_graph = None
    elif project_graph is None and file_paths:
        custom_locks = getattr(config, "custom_lock_names", None)
        project_graph = ProjectSymbolGraph.build(
            file_paths,
            roots=roots,
            custom_lock_names=custom_locks,
            parsed_modules=modules_map,
        )

    findings: list[ASTFinding] = []
    # scan_file handles cache hits and misses using the same parsed module.
    def _scan_one(fp: Path) -> list[ASTFinding]:
        resolved = fp.resolve()
        pm = modules_map.get(resolved) or modules_map.get(fp)
        return scan_file(
            fp,
            custom_rules=custom_rules,
            cache_manager=cache_manager,
            suppression_filter=active_filter,
            config=config,
            project_graph=project_graph,
            parsed_module=pm,
        )

    if file_paths:
        if effective_jobs > 1 and len(file_paths) > 1:
            with concurrent.futures.ThreadPoolExecutor(max_workers=effective_jobs) as executor:
                futures_map = {executor.submit(_scan_one, fp): fp for fp in file_paths}
                for future in concurrent.futures.as_completed(futures_map):
                    file_findings = future.result()
                    findings.extend(file_findings)
        else:
            for fp in file_paths:
                findings.extend(_scan_one(fp))

    targets = {path.resolve() for path in file_paths}
    if project_graph is not None and targets:
        from concurrency_guard.deadlock_graph import project_deadlocks

        for cycle in project_deadlocks(((p, m.tree) for p, m in modules_map.items()), project_graph):
            if Path(cycle.filename).resolve() not in targets:
                continue
            findings.extend(active_filter.filter_findings([cycle], file_path=Path(cycle.filename)))

    # Step 5: Taint tracking & inter-procedural shared state hazards
    context_paths = sorted(set(modules_map) | targets) if targets else []
    trees = {p: module.tree for p, module in modules_map.items()}
    graph = build_call_graph(context_paths, roots=roots, trees=trees)
    taint_findings = find_tainted_shared_state_mutations(context_paths, graph, targets=targets, trees=trees)
    for finding in taint_findings:
        if not active_filter.should_suppress("CG-015", Path(finding.filename), finding.lineno):
            findings.append(
                ASTFinding(
                    rule_id="CG-015",
                    filename=finding.filename,
                    lineno=finding.lineno,
                    function_name=finding.function_name,
                    message=(
                        "Tainted Shared State Mutation: a local variable referencing shared state is "
                        "mutated without concurrency controls."
                    ),
                    suggested_fix_hint=(
                        "Protect the complete shared-state access with the appropriate lock or atomic "
                        "operation before mutating the local reference."
                    ),
                )
            )
        else:
            active_filter.suppressed_count += 1

    reported: set[tuple[str, str]] = set()
    for mutation in graph.shared_mutations:
        mutated = graph.functions[mutation]
        for caller_name in graph.callers_of(mutation):
            caller = graph.functions[caller_name]
            if caller.filename == mutated.filename or Path(caller.filename).resolve() not in targets:
                continue
            key = (caller_name, mutation)
            if key in reported:
                continue
            reported.add(key)
            if not active_filter.should_suppress("CG-014", Path(caller.filename), caller.lineno):
                findings.append(
                    ASTFinding(
                        rule_id="CG-014",
                        filename=caller.filename,
                        lineno=caller.lineno,
                        function_name=caller.name,
                        message=(
                            f"Inter-procedural shared-state race: call chain reaches '{mutation}', "
                            "which mutates module shared state."
                        ),
                        suggested_fix_hint=(
                            "Propagate a lock or synchronization boundary through the call chain, "
                            "or make the shared-state operation atomic in the callee."
                        ),
                    )
                )
            else:
                active_filter.suppressed_count += 1

    # Run plugins independently of the built-in finding cache.
    for path in sorted({path.resolve() for path in file_paths}):
        module = modules_map.get(path)
        if module is None:
            continue
        for plugin in plugins:
            try:
                results = plugin.check(module)
                if not isinstance(results, list):
                    raise PluginError("check must return a list of findings")
                if any(not isinstance(item, ASTFinding) or item.rule_id != plugin.rule_id for item in results):
                    raise PluginError("check must return ASTFinding instances with the plugin rule_id")
                if any(type(item.lineno) is not int or item.lineno < 1 or not isinstance(item.message, str)
                       for item in results):
                    raise PluginError("invalid finding location or message")
                plugin_findings = [
                    replace(item, filename=str(path), confidence=plugin.severity, cwe=plugin.cwe)
                    for item in results
                ]
                findings.extend(active_filter.filter_findings(plugin_findings, file_path=path))
            except Exception as exc:
                raise PluginError(f"Rule plugin {plugin.rule_id} failed on {path}: {exc}") from exc

    if config is not None and hasattr(config, "is_rule_enabled"):
        rule_root = roots[0] if roots else getattr(config, "config_source", None)
        if rule_root is not None and hasattr(rule_root, "is_file") and rule_root.is_file():
            rule_root = rule_root.parent
        findings = [
            f for f in findings
            if config.is_rule_enabled(f.rule_id, file_path=f.filename, root_dir=rule_root)
        ]

    # Step 6: Deterministic output ordering
    return sort_findings(findings)


def scan_directory_parallel(
    dir_path: Path,
    custom_rules: Optional[list[dict[str, Any]]] = None,
    cache_manager: Optional[Any] = None,
    suppression_filter: Optional[SuppressionFilter] = None,
    workers: Optional[int] = None,
    jobs: Optional[int] = None,
    config: Optional[Any] = None,
    cross_file: bool = True,
) -> list[ASTFinding]:
    """Scan a directory using parse-once IR and parallel worker execution."""
    py_files = discover_python_files(dir_path, config=config)
    return scan_project_parallel(
        py_files,
        roots=[dir_path],
        custom_rules=custom_rules,
        cache_manager=cache_manager,
        suppression_filter=suppression_filter,
        workers=workers,
        jobs=jobs,
        config=config,
        cross_file=cross_file,
    )
