# Changelog

## Unreleased

## 4.22.0

- Harden AST, taint, call-graph, shared-state, and deadlock analyzers: support Django `.asave()` commits and `AnnAssign` mutations in `CG-023`, track `file=` keyword paths in `CG-010` and `AnnAssign` reads in `CG-008`, invalidate taint cleanly across `with ... as` `optional_vars`, emit `AnnAssign` and `Delete` write events across `await` in `shared_writes`, treat `mutex` identifiers alongside `lock` names in `project_deadlocks`, and encode `ProjectSymbolGraph` dependency digests with length prefixes.
- Harden flow, scoping, and runtime runners: canonicalize `BaseEventLoop`/`AbstractEventLoop` async methods and integer `Dict` subscripts in `async_scope`, forward keyword `functools.partial` args in `callbacks`, support `NamedExpr` walrus targets in `callback_choices`, accept signed constants in `iterations` and `loop_values`, discover `SessionLocal`/`session_factory` aliases and collection mutators in `runner`, and validate non-empty function names and baseline failures in headless verification.
- Harden patchers, caches, IDE/reporting tooling, and `cguard` compatibility: handle `cst.AnnAssign` mutations in `SharedStateLockTransformer`, normalize dot segments in `FileCache`, survive stat `OSError` in `CacheManager.purge_stale_entries`, export all public symbols from `scanner`, `patcher`, `runner`, `cguard.explain`, and new `cguard.{runner,patcher,reporter,taint_tracker,suppression}` compatibility mirrors, enforce 30s timeouts and encoding safety in `gh_review`, handle untracked `didSave` URIs and trimmed confidence severities in `lsp`, validate bool options in `watch`, and add 59 dedicated regression and E2E test suites.

## 4.21.0

- Harden flow, dispatch, and async scoping engines: canonicalize `BaseEventLoop`/`AbstractEventLoop` async methods and unwrap multi-arg `functools.partial` calls in `async_scope`, forward keyword `functools.partial` args in `callbacks`, guard starred `partial` args in `callback_contracts`, fold `reversed()`/`iter()` cardinality in `iterations`, evaluate full chained comparisons in `loop_values`, support `.lstrip()`/`.rstrip()`/`.title()` in `runtime_keys`, filter tuple prefix/suffix arguments in `selector_values`, invalidate `asyncio.Runner` handles on walrus `NamedExpr` rebinding in `event_loop`, and validate signed scalar digits in `dispatch`.
- Harden AST, CFG, taint, and call-graph scanners: detect `with_for_update=True` and `select_for_update()` (including keyword-only ORM calls) in `cfg.query_info`, track `AnnAssign` mutations in `CG-022` and typed `AnnAssign` locals in dynamic dispatch analysis, track `collections` containers, comprehensions, and `Delete` sinks across `taint_tracker` and `call_graph`, and add `SuppressionFilter.clear()` with positive line bounds and `git_filter` `base_ref` validation.
- Harden tooling, patchers, reporters, CLI, and LSP: preserve nested `@transaction.atomic` state in `TransactionOnCommitTransformer`, escape Markdown table delimiters in `report`, preserve dotfiles in `gh_review` path normalization, strip whitespace in SARIF confidence mapping, support standalone `[concurrency-guard]` TOML sections in `config`, use `workspaceFolders` fallback in `lsp`, emit watch cycles on file deletions, use `atomic_write_text` for CLI plain-text reports, guard `OSError` / `UnicodeError` across `baseline` and `diff_utils`, and add 24 dedicated regression test suites.

## 4.20.0

- Harden async, callback, coroutine, and deadlock analysis: track `AnnAssign` and `Semaphore`/`BoundedSemaphore` locks in project deadlock identity graphs (`CG-029`), preserve coroutine ownership and `AsyncSession` flow across `match`/`case` and `try`/`except`/`finally` arms (`CG-031`, `CG-034`, `CG-036`), track `__init__` `self.<attr>` state and locks (`CG-030`), detect `asyncio.Runner` assignments (`CG-037`) and keyword `callback=` runners (`CG-040`), pair nested block siblings for callback review (`CG-042`), and canonicalize `asyncio.locks`/`exceptions`/`futures` aliases.
- Harden dispatch, iteration, loop-summary, and key-folding engines: union reachable `BoolOp` `or` branch facts in `narrow()`, apply `finally`-block table clears/writes across `try` exits, unwrap `Annotated`/`Optional`/`|` `Literal` annotations in `seed()`, resolve `IntEnum`, `.upper()`/`.capitalize()`/`.swapcase()`, `dict.fromkeys` dispatch tables, finite float scalars in `truth_of()`, bitwise/shift ops and reversed guards in `loop_values`, two-arg `range(0, i)` triangular bounds, and `sorted(..., reverse=...)`/composed zero-trip adapters.
- Harden scanner, fixer, cache, CLI, and `cguard` package parity: support Python 3.11+ `TryStar` (`except*`) in `cfg` and `taint_tracker`, ignore out-of-root relative imports and mixed roots in `call_graph`, match `pkg/__init__.py` suffix fallbacks in `project_graph`, preserve outer wildcard suppressions on rule-scoped `# cg:ignore-end` with `TokenError` recovery, stack nested function scopes in `TransactionOnCommitTransformer`, resolve symlinked paths in `diff_utils`, add `cguard explain --list`, deduplicate `gh_review` single-run comments and `config` lists, normalize `baseline`/`report` CWEs, mirror `cguard.{cfg,async_rules,explain,scenarios,shared_state}`, and unlink corrupt cache entries automatically.

## 4.19.0

- Harden `CG-001`..`CG-030` AST, CFG, and taint rules: detect comprehension/while-loop queries (`CG-003`), `Request.headers` idempotency reads (`CG-002`), `flush()` `IntegrityError` & upserts (`CG-004`), line-ordered variable rebinding and loop targets (`CG-001`), ARQ `pool.enqueue_job` and multi-commit dispatch windows (`CG-022`), sequential transaction lock spans (`CG-024`), sync `httpx`/`os.system` in coroutines (`CG-025`), typed `BackgroundTasks` (`CG-019`), `ast.Match` CFG arms & taint tracking (`CG-015`, `CG-028`, `CG-030`), and nested-scope exclusion inside `with` blocks.
- Fix `ClassName.method_name` collisions, `posonlyargs`/`kwonlyargs` offsets, `__init__.py` relative imports, `ClassDef` Pass-3 propagation, and longest-prefix module resolution in call/project graphs.
- Harden LibCST auto-fixers (`@transaction.atomic` on_commit, Django `first`/`last`/`aget`, `AsyncSleepTransformer` `AnnAssign`/`Return`), per-loop barrier locks, `Optional`/`Union`/`Annotated`/`Decimal`/`UUID` schema synthesis, and multi-worker simulator reproducers.
- Harden `gh-review` diff quoting/path boundaries/PR comment pagination, watch `st_mtime_ns`+`st_size` fast-path, LSP workspace config & Windows drive URI decoding, SARIF evidence clamping, and CLI report format inference.

## 4.18.0

- Skip unreachable work in empty built-in and itertools loops, including fully masked compress inputs and impossible combinations.
- Track mixed zip inputs with up to eight bindings, literal slices, compressed values and flattened chain inputs.
- Follow string predicates and extend selector review to whitespace splitting, directional trims and literal slices.
- Refresh cached analysis and document the GitHub check workflow with a Django wallet example.

## 4.17.0

- Raise the default shared loop budget to 524,288 visits. Compute supported polynomial sums, coupled counters and triangular sums directly.
- Trace bounded iterator adapters and skip unreachable work in empty iterators and invalid literal ranges.
- Refine truth and string guards. Follow split, partition, replacement and decimal counts in offline review. Runtime examples remain advisory.
- Invalidate cached findings from earlier dispatch analysis.

## 4.16.0

- Increase the default shared loop budget to 262,144. Configure it with --max-loop-iterations or max_loop_iterations in TOML.
- Resolve affine integer sums, guarded triangular writes, bounded itertools.product calls and index exits following simple assignments.
- Exclude unreachable work for known empty named ranges and strict zip length mismatches.
- Keep correlated offline input scenarios separate and deduplicate advisory findings across up to 16 records per function.

## 4.15.0

- Follow dependent range bounds and arithmetic guards across up to 131,072 shared visits. Honor simple leading break and continue guards.
- Compute exact sums for supported integer counter loops. Preserve simultaneous assignment order and invalidate stale targets after unknown unpacking.
- Use single integer offline examples for runtime loop bounds, including awaited calls. Keep inferred examples advisory.

## 4.14.0

- Stream range-based loops with a shared 65,536-iteration limit. Summarize fixed writes behind simple index comparisons and skip more empty iterables.
- Extend CG-042 review to conditional registries, saved dictionary lookups and asyncio future completion handlers.
- Support optional UTF-8 byte columns for offline returns, local reads and external mutations. Resolve integer return examples used as sequence indices.
- Preserve uncertainty in partially known indices and recognize signed and Boolean positions.

## 4.13.0

- Explore up to 16,384 shared loop iterations. Summarize nested constant writes, narrow compound integer guards and handle more range adapters.
- Review callback choices through partial applications, local registries, dictionary defaults and random selection. Distinguish synchronous ExitStack registration from async cleanup.
- Model third-party call returns offline with CG-039. Follow normalized strings and preserve the original attribution of unrelated review findings.
- Skip more empty loops and protect scans against oversized integer conversions.

## 4.12.0

- Add opt-in CG-042 for ambiguous coroutine callbacks on synchronous hooks and event-loop schedulers.
- Follow more dictionary updates through local and imported helpers. Accept offline mutation examples for advisory CG-039 findings.
- Explore up to 4,096 shared loop iterations, narrow integer guards and discard partial dispatch proofs when budgets run out.

## 4.11.0

- Add CG-041 for synchronous third-party hooks and configurable callback positions. Extend CG-040 to recognized task and future completion callbacks.
- Follow simple external dictionary writers while treating unverified changes as advisory. Keep findings that precede an escape.
- Simulate up to 256 ordered iterations and table entries. Handle signed ranges, enumerate, zip and reversed, and skip empty built-in ranges.

## 4.10.0

- Add CG-040 for incompatible asyncio callbacks, with source and registration evidence and manual scheduling guidance.
- Follow local dispatch table mutations, short registration loops, bound callbacks and simple forwarding helpers.
- Avoid stale reports after pattern capture, opaque updates and empty iteration. Review conflicting loop and branch targets with --review-dispatch.

## 4.9.0

- Resolve runtime selectors using guard conditions, early exits, match cases and simple return helpers across project files.
- Add optional CG-038 dispatch reviews and CG-039 offline input examples with ordered evidence and manual guidance.
- Reject impossible lookups and stale bindings. Bound dispatch exploration and separate cached results by review mode and input digest.

## 4.8.0

- Infer generated asyncio attribute names from bounded string expressions without evaluating user code.
- Resolve equivalent branch assignments and read-only local dispatch tables when all possible targets agree.
- Reduce false positives from overwritten loop parameters, unreachable comprehension bodies and unsupported lookups.
- Move checkout, Python setup and SARIF upload actions to Node 24 across CI, publishing and the reusable action.

## 4.7.0

- Resolve asyncio aliases through literal getattr and attrgetter, saved loop methods, fixed dispatch tables, tuple assignments, and matching conditional branches.
- Track straight-line reassignments for CG-026 and CG-037. Skip unreachable launches and respect comprehension shadowing.
- Detect nested loop entry in eager defaults, decorators and class bases. Recognize more shared session launches, cancellation aliases and TaskGroup imports.
- Refresh the scan cache. Unknown runtime dispatch still requires manual review.

## 4.6.0

- Detect nested synchronous event loop entry inside async functions with CG-037. Reports include the function and call site, with manual guidance for choosing the correct loop.
- Stop treating TaskGroup-owned tasks as orphaned. Recognize stable scheduler aliases, saved event loops, and discarded ensure_future calls with known local coroutines.
- Track coroutine reuse through shield, ensure_future, awaited wait_for, TaskGroup aliases, synchronous contexts and exception groups.

## 4.5.0

- Detect repeated consumption of known local native coroutines (CG-036). JSON, editor diagnostics and SARIF identify the allocation and both consumers. Manual guidance distinguishes separate execution from sharing one result.
- Follow saved scheduler callables and sessions created by async sessionmaker transaction contexts. Distinguish repeated launches of a single coroutine from concurrent use by two distinct coroutines.
- Check callable aliases and known argument bindings before reporting discarded coroutine objects. Improve cancellation tracking when a finally suite re-raises a replacement exception.

## 4.4.0

- CG-035 detects discarded calls to local coroutine functions. Reports point to the definition and call site, with manual guidance on awaiting the call or scheduling and joining a task.
- Resolve asyncio names across lexical scopes and follow sessions captured by saved coroutines. Recognize task aliases and guaranteed joins when checking session lifetimes.
- Explore up to 16 paths per function when checking session sharing, including paths where loops run zero times or a conditional assignment never executes.
- Track cancellation exception identity through assignment expressions, branches, and cleanup to distinguish re-raises from replacements.
- Verified with 765 passing engine tests.

## 4.3.9

- Follow cancellation aliases across branches, nested handlers and cleanup. Distinguish asyncio cancellation from the exception raised by concurrent futures.
- Recognize literal task collections in gather calls and keyword task inputs to wait. Respect more session rebinding sites.
- Skip automatic rewrites that conflict with application bindings, defer effectful arguments or use one lock for multiple output files.
- Reuse import resolutions within a package directory. Leave ambiguous module suffixes unresolved.
- Preserve SQLite caches on transient errors, validate cached evidence and use Python source encoding and physical lines for baseline anchors.
- Reject invalid editor document versions and align editor and fixer positions on files containing form feeds.

## 4.3.8

- Generate legacy PR Markdown reports without importing the scanned Python module.
- Add optional strict input checks to scans. Protect baseline snapshots against parse failures, partial Git scopes and inconsistent metadata.
- Reject invalid Git bases and malformed configuration settings. Resolve custom rule files consistently for simulation, review and baseline generation.
- Guard against source/output collisions and apply project scan settings to executive reports.

## 4.3.7

- Preserve arithmetic grouping in Django field updates. Limit row locking to reported queries and skip unsafe model reuse, ambiguous bindings and unrelated field edits.
- Retain warnings for balance checks followed by atomic arithmetic. Reduce false positives for independent field calculations and rebound model variables.
- Recognize more blocking I/O imports and avoid lookalike method names. Verify sleep aliases before rewriting and reuse unshadowed asyncio imports for cancellation handlers.
- Honor rule selection and per-file ignores during fixes. Attribute verified edits by rule and function and report manual findings against the input lines.
- Surface unreadable inputs, compile patch candidates and preserve missing final newlines in unified diffs.

## 4.3.6

- Track time imports, cancellation in exception groups and match branches, session aliases, task joins and helper lock arguments.
- Narrow automatic edits around suppressions, nested functions, shadowed imports and deferred dispatch. Check source freshness before replacement.
- Include importers of removed modules in diff scans, reuse parsed dependency hashes and validate plugin and cache results.
- Improve repeated baseline matching and surface file-level analysis failures.

## 4.3.5

- Require application-level deduplication for CG-002. The fixer preserves the HTTP request signature.
- Preserve whitespace in Git paths during changed-file scans and handle staged files in new repositories.
- Honor Python source encodings and suppression directives in watch mode, report partial scans, and limit automatic edits to findings from enabled rules.
- Improve editor protocol framing, protect full buffers from partial edits, and align quick fixes with the supported rule registry.
- Distinguish executor callbacks from eagerly evaluated blocking calls and preserve nested synchronous functions when rewriting async sleeps.
- Correct CG-012 guidance for Memcached counters and report the installed version in GitHub review requests.

## 4.3.4

- Isolate cached findings by file and source revision, recover from malformed entries, and reuse parsed ASTs across analysis passes.
- Improve Django row-lock detection, multiline suppressions, and taint tracking for same-named methods. Bound analysis of deeply nested source.
- Reject autofixes that introduce new findings, skip unsafe file-lock and Tortoise rewrites, and preserve source encoding and line endings.

- Honor configured worker and cross-file settings. Resolve configured rule files relative to the configuration directory.
- Report malformed rule files and baselines as CLI usage errors. Validate scan format and baseline-only options.
- Use complete UTF-16 edit ranges for editor fixes, retain the latest document version, and display low-confidence findings as information.
- Track local TaskGroup aliases and recognize directly awaited single-task gather calls.

## 4.3.3

- Improve CG-031 reachability across terminating branches and preserve possible task overlap when a loop may run zero times.
- Detect detached session method calls in CG-034 and skip task launches inside constant-false loops.

## 4.3.2

- Require AsyncSession evidence for CG-031 and distinguish sequential TaskGroup joins from concurrent use.
- Recognize more complete task joins before session exit and skip unreachable task launches in CG-034.
- Honor Python source encoding declarations in project and single-file scans.

## 4.3.1

- Recognize direct task joins in assignments and returns.
- Skip constant dead branches and stop treating rebound names as active TaskGroups.
- Preserve the outer session boundary after scanning nested session contexts.
- Restore the original markdown-it-py lockfile pin and its matching artifact metadata.

## 4.3.0

- Add CG-034 for tasks that may use an async database session after its context exits.
- Distinguish a nested handler's bare raise from propagation of the original cancellation.
- Decode editor file URIs and use UTF-16 diagnostic columns with ordered ranges.

## 4.2.0

- Reuse the full project symbol graph for diff scans and limit findings to impacted files.
- Verify that rewritten code clears the target finding before accepting an automatic fix.
- Bound CFG lock-binding analysis to 128 distinct states per function and warn when analysis is partial.
- Track local session aliases and factory-created sessions in CG-031, distinguish mutually exclusive task creation branches, and show both task sites and the session origin.
- Detect explicit cancellation handlers that swallow cancellation. Leave cleanup-sensitive handlers for manual review.
- Include ordered evidence in JSON, HTML, LSP related information, and SARIF code flows.
- Add `cguard explain RULE_ID` with production impact, paired code snippets, and fix availability for all 33 built-in rules.

## 4.1.0

- Restore installation and CLI startup on Python 3.9 and 3.10.
- Keep the language server running after malformed editor requests. Offer the CG-033 cancellation fix in editor code actions.
- Preserve unrelated files during file-cache cleanup and preserve unrelated SQLite cache entries during filtered scans.
- Add `cguard --version` and check CLI startup on additional Python versions in CI.
- Include the examples and changelog in the source distribution.

## 4.0.0

- Detect shared async sessions, recursive async lock acquisition, and swallowed cancellation.
- Add a LibCST cancellation fix and SARIF and HTML reporting for the new rules.
- Add an opt-in SDK for trusted local Python rule plugins.
- Add Git diff scanning of committed Python changes and their transitive importers.

## 3.10.0

- Replace source fixes, reports, baselines, and file-cache entries atomically.
- Skip symlinks during file discovery and check project import and file-cache path boundaries.
- Recover from malformed Python input and bound control-flow graph depth and block count.
- Recover from malformed LSP JSON-RPC frames.
- Validate SARIF rule identifiers, severity levels, and CWE metadata before serialization.
