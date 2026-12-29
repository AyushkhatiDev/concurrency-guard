<div align="center">

# ConcurrencyGuard

**Catch the race before the merge.**

Find race conditions, deadlocks and unsafe async code in Python.

[![PyPI](https://img.shields.io/pypi/v/concurrency-guard)](https://pypi.org/project/concurrency-guard/)
[![CI](https://github.com/AyushkhatiDev/concurrency-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/AyushkhatiDev/concurrency-guard/actions/workflows/ci.yml)
[![MIT License](https://img.shields.io/badge/license-MIT-blue)](./LICENSE)

[Install on GitHub](https://github.com/apps/concurrencyguard/installations/new) · [Quick start](#quick-start) · [What it catches](#what-it-catches) · [CI and reports](#ci-and-reports) · [Interactive examples](https://concurrencyguard.dev)

</div>

ConcurrencyGuard (`cguard`) scans Python code for concurrency bugs that can be hard to spot in review. It reports the file, line, and rule ID, and suggests what to change. The static scan reads your source without running it.

## See a race in a pull request

Two requests each try to withdraw $80 from a wallet with $100. Both can read $100, pass the balance check and save $20. One deduction disappears.

In [demo PR #3](https://github.com/AyushkhatiDev/concurrencyguard-demo/pull/3), **CGuard Cloud** flags the unlocked [read on line 17](https://github.com/AyushkhatiDev/concurrencyguard-demo/blob/510385ee1ba575436c9d39bba232d956e862ca04/app/wallet_service.py#L17). Open the [GitHub check](https://github.com/AyushkhatiDev/concurrencyguard-demo/runs/147648620804) to see the annotation.

One way to protect this operation in Django is to check the balance and deduct the amount in one database update.

~~~python
from django.db.models import F

updated = Wallet.objects.filter(
    id=user_id, balance__gte=amount
).update(balance=F("balance") - amount)
if not updated:
    raise InsufficientFunds()
~~~

This example assumes a positive amount and an existing wallet. Review transaction boundaries if other writes must succeed together.

[Install the GitHub App](https://github.com/apps/concurrencyguard/installations/new) on selected repositories to review pull requests automatically, or use the CLI below.

## Quick start

```sh
python -m pip install concurrency-guard
cguard scan .
```

Scan a single file by passing its path instead of `.`. To see what an available automatic fix would change, run `cguard fix . --diff`. Apply the changes with `cguard fix . --write`.

ConcurrencyGuard supports Python 3.9 and newer. Run `cguard --version` (or `-V`) to check which release your terminal is using. Run `cguard explain --list` to list every built-in rule, or `cguard explain CG-031` to see why sharing one database session across concurrent tasks can fail and how to use a separate session per task.

CG-031 shows where the session came from and which two tasks share it. JSON and HTML reports, editor diagnostics, and SARIF exports carry those locations in order. Use `cguard scan . --diff-base origin/main` in CI to check changed files and their callers with unchanged helpers available for analysis.

![ConcurrencyGuard terminal demo](https://raw.githubusercontent.com/AyushkhatiDev/concurrency-guard/main/demo.gif)

## What it catches

| Area | Example findings |
| --- | --- |
| Database writes | Missing row locks, incomplete locking across branches, and check-then-insert races |
| Deadlocks | Functions in different files acquire the same locks in opposite orders |
| Async Python | Shared state changes across an `await`, blocking calls in coroutines, and orphaned tasks |
| Redis and background jobs | Non-atomic check-then-set operations, unsafe lock release, and retry or transaction hazards |

The scanner includes checks for SQLAlchemy, SQLModel, Django ORM, Tortoise ORM, asyncio, Redis, and Celery.

CG-028 finds branch paths that can mutate and commit without the lock held on another path. CG-029 traces cross-file lock-order cycles to their acquisition sites. CG-030 detects when a coroutine reads shared module or class state, awaits, and then writes to it without continuous lock protection.

```sh
cguard scan . --select-rule CG-028,CG-029,CG-030
```

CG-031 requires evidence that a shared value is an `AsyncSession`, such as a type annotation or a recognized session factory. Untyped parameters named `db` or `session` alone do not trigger the rule.

### Keep tasks inside the session scope

CG-034 flags a task that can keep using an async database session after its context exits. Keep the task group inside the session scope so it joins before the session closes, or open a separate session inside the task.

```python
async with session_factory() as db:
    async with asyncio.TaskGroup() as group:
        group.create_task(load(db))
```

Run `cguard explain CG-034` for a paired example and remediation guidance.

## CI and reports

```sh
# Export findings for GitHub Code Scanning
cguard scan . --format sarif --output cguard.sarif

# Open an HTML audit report in your browser
cguard report . --format html --output cguard-report.html
```

The scan exits with status 1 when it reports findings. For a GitHub Actions setup, see the [example Code Scanning workflow](./examples/github-code-scanning.yml). Use `cguard scan . --base-ref origin/main` to scan changed files. Use `cguard scan . --diff-base origin/main` to include transitive importers of committed changes.

Deadlock checks resolve local functions and methods by their receiver and class. Redis checks distinguish Redis operations from generic file-cache calls and match the receiver and key.

When scanning this repository, `examples/` and `tests/` include intentional unsafe code used to demonstrate and verify findings. Run `cguard scan src/` to audit the scanner implementation.

The scanner recognizes simple repeated database status assignments in retryable tasks and keeps retry warnings when `acks_late=True` is the only safeguard. Arithmetic writes, inserts, state-dependent transitions, and unknown side-effect calls retain their diagnostics.

## More commands

| Command | When to use it |
| --- | --- |
| `cguard verify --help` | Run a concurrency stress test against supported targets |
| `cguard simulate --help` | Explore a possible execution order behind a finding |
| `cguard baseline --help` | Track existing findings so CI can focus on new ones |
| `cguard watch --help` | Rescan while you edit |
| `cguard lsp --help` | Set up editor diagnostics |

Run `cguard --help` for the full command list.

## Async checks

| Rule | What to review | CWE |
| --- | --- | --- |
| CG-031 | Multiple coroutines in `asyncio.gather` or a `TaskGroup` use one async database session. Give each task its own session. | CWE-362 |
| CG-032 | An async lock is acquired again inside its own context, directly or by an awaited helper. | CWE-833 |
| CG-033 | A broad or explicit cancellation handler can swallow cancellation. Re-raise it after any required cleanup. | CWE-662 |

Use `cguard fix . --dry-run --format json` to inspect each file. The `fixed_rules` list identifies rules with verified edits in the preview. Check `skipped` for other sites that need review, including sites under the same rule. Project selection, ignored rules and per-file ignores apply to writes.

For Django, an atomic field increment alone cannot protect a balance check made before the update. CG-016 can still report that race after a CG-017 rewrite. Review the transaction boundary or enforce the balance condition in the database update. Repeated saves and later use of a model instance require care because an assigned expression can persist across saves. [Django expression documentation](https://docs.djangoproject.com/en/5.2/ref/models/expressions/#f-assignments-persist-after-model-save)

Preview the cancellation fix with `cguard fix . --rule CG-033 --diff`. Broad handlers with cleanup and explicit cancellation handlers require manual review.

### Scan changes and their callers

Run `cguard scan . --diff-base origin/main` to check committed Python changes since the merge base and the files that transitively import them. Fetch the base ref in CI before scanning. The scanner builds the import graph before running rules on the selected files.

### Add a local rule

Declare workspace-relative Python files in `pyproject.toml`.

```toml
[tool.cguard]
plugins = ["rules/my_rule.py"]
```

Export a `PLUGIN` instance implementing `CGuardRulePlugin` from `cguard.plugins`. Provide a unique uppercase `rule_id`, a `severity` of `HIGH`, `MEDIUM`, or `LOW`, a `cwe` such as `CWE-362`, and a `check(module)` method returning `ASTFinding` values with the same rule ID. The `ParsedModule` gives the rule the file path, source text, and parsed AST.

Run `cguard scan . --allow-plugins` for projects whose Python plugins you trust. Plugins run as Python code with the scanner process's permissions.

## Analysis limits and advanced examples

A clean scan covers the supported patterns in the files analyzed. Unknown runtime values, external mutations and complex callbacks can leave targets unresolved. Use advisory review for ambiguous dispatch and check partial-analysis warnings before relying on a result.

The scanner follows mixed ranges, strings and literal lists in zip calls with up to eight positions. It can track literal slices, known compression masks and flat groups passed to itertools.chain.from_iterable. A zero-trip loop skips its body, but its else clause can still run. Rejected mask entries count toward the shared work budget.

### Checking async code

CG-025 detects blocking calls through imports such as `import time as t` and `from time import sleep as pause`. For an async delay, use `await asyncio.sleep(seconds)`. For blocking work, pass the callable and arguments separately to `asyncio.to_thread` so the worker runs the call.

CG-025 also follows direct and aliased imports of blocking Requests, urllib and subprocess APIs. The fixer uses LibCST to resolve imported `time.sleep` calls and leaves ambiguous calls for review. CG-033 can reuse an existing unshadowed `import asyncio` to keep cancellation fixes local.

CG-033 follows local aliases of the caught cancellation exception. For example, `saved = exc` followed by `raise saved` propagates cancellation. If a branch can replace `saved` with another exception, the handler needs review. CG-034 recognizes completed joins such as `await asyncio.wait(fs={task})`. A timeout can leave the task running after its session closes.

Use `cguard scan . --strict-inputs` in CI to fail when an input cannot be read or parsed. Baseline creation and updates require parseable inputs. Run updates against the complete baseline scope. Changed-file scans reject an unknown Git base.

Preview fixes with `cguard fix . --rule CG-025 --diff`. Review skipped findings manually, especially when an import would shadow a local name or a callback would capture a changing loop variable.

### Find a coroutine that never runs

CG-035 flags a known local coroutine called as a standalone statement. In the example below, `finish()` returns without flushing the queue.

```python
async def flush():
    await queue.flush()

async def finish():
    flush()  # CG-035
```

Use `await flush()` when the caller needs the flush to finish. If the work should run concurrently, give the task a lifetime and decide who joins it. Run `cguard explain CG-035` for examples. The report links the coroutine definition to the discarded call. Decorated or dynamically resolved callables require manual review.

CG-031 follows sessions captured by coroutine variables passed to `gather`. CG-034 follows local task aliases through a guaranteed join. Branch analysis explores up to 16 alternatives per function, so complex paths can still require review.

### Catch coroutine reuse

CG-036 reports a second consumption of a known local coroutine object. Reports link its creation, first consumption, and reuse.

```python
async def fetch():
    return 42

async def example():
    pending = fetch()
    first = await pending
    second = await pending  # CG-036: this raises RuntimeError
```

Call `fetch()` again if the operation should run twice. To run it once and share the result, keep the result or create a task with `asyncio.create_task(fetch())` and await that task. The fixer leaves this scheduling choice to you. Run `cguard explain CG-036` for examples. Dynamic factories and unknown awaitables may require manual review.

### Async aliases and dynamic dispatch

The scanner follows known asyncio operations through module copies, saved methods, annotated assignments, tuple unpacking, and literal attribute lookups. For example, this discarded task is reported by CG-026.

```python
import asyncio

async def start(refresh):
    launch = getattr(asyncio, "create_task")
    launch(refresh())
```

Keep the task and await it, or use a TaskGroup to own its lifetime. For CG-026 and CG-037 the scanner tracks straight-line reassignments. The scanner can resolve short keys built from known strings using concatenation, simple f-strings, or literal joins.

```python
async def schedule(refresh, choice):
    verb = "create"
    launch = getattr(asyncio, f"{verb}_task")
    routes = {"fast": launch, "normal": asyncio.create_task}
    routes[choice](refresh())  # CG-026 for either successful lookup
```

For an unknown key, the scanner checks whether all possible targets agree. Default scans skip conflicting targets and tables that escape to unknown code. Generated keys are limited to 128 characters and 12 levels of expression nesting. Arbitrary callbacks and runtime inputs can still hide calls. The scanner never evaluates user code to discover a key.

### Review dispatch choices

A guard such as *if key == "run"* lets the scanner resolve a dynamic lookup on that path. It also follows simple return helpers up to three calls deep. Mixed targets stay quiet during ordinary scans.

~~~python
import asyncio

async def handle(key, safe, work):
    routes = {"go": asyncio.run, "stay": safe}
    routes[key](work())
~~~

~~~sh
cguard scan . --review-dispatch
cguard explain CG-038
cguard scan . --runtime-inputs runtime-inputs.json --format json
cguard explain CG-039
~~~

CG-038 identifies a possible nested event loop or discarded task among competing targets. CG-039 identifies a possible hazard from offline examples. Both are manual review findings with low confidence. They do not fail a scan unless explicitly selected with --select-rule. Proven findings still count normally.

Save the following as *runtime-inputs.json* for a function called *handle* in *app.py*.

~~~json
{
  "version": 1,
  "inputs": [{
    "file": "app.py",
    "function": "handle",
    "parameters": {"key": ["go"]},
    "environment": {"ASYNC_MODE": ["run"]},
    "config": {"worker.mode": ["run"]},
    "request": {"action": ["run"]},
    "cli": {"mode": ["run"]},
    "returns": [{"call": "vendor.mode", "line": 39, "column": 19, "values": [" RUN ", "sleep"]}],
    "mutations": [{"name": "routes", "line": 40, "key": "go", "targets": ["asyncio.run"]}],
    "locals": [{"name": "handler", "line": 42, "values": ["run"]}]
  }]
}
~~~

Use *returns* to model a selector such as `mode = (await vendor.mode()).strip().lower()`. Match the dotted name as written in the source and the line where the call starts. The scanner accepts up to 128 return sites per function and 32 examples per site. Use an optional **column** in *returns*, *locals*, or *mutations* to distinguish sites on the same line. Count UTF-8 bytes starting at 1 from the beginning of the line, including indentation. For a call, point to the first byte of the callee. For a local, point to the first byte of the variable name. Omit the column to cover all matching sites on that line. Avoid mixing line-wide and column-specific examples for the same site. Only review findings use these values. A single integer example can supply a range bound, including a value returned by an awaited call. Multiple possible bounds remain unresolved when they do not determine one integer.

Use *mutations* when a call like `configure(routes)` can change a local dictionary. Give the call's line number, the dictionary variable, and the string key the helper may change. The supported targets are `asyncio.run` and `asyncio.create_task`. A matching example can produce CG-039. Simple synchronous helper writes can also be resolved directly from source without examples.

Paths are relative to the scan root or the parent of a single scanned file. Use dotted names for methods. Local line numbers identify reads. Environment examples match os.getenv and os.environ. Use config or settings, request, and args or cli as field roots. Examples can include up to 32 scalar alternatives per field, with strings up to 128 characters. The JSON file is limited to 1 MiB and 1,024 entries. Use synthetic data. The scanner does not read live selector values or execute the scanned module to resolve them.

Offline review can follow a decimal string through int(raw) into a range bound, or a name through raw.split(":")[-1], partition and replace with literal arguments. It also supports whitespace splitting, literal slices and directional trimming such as raw.lstrip("-"). Supply one count per scenario. These examples never replace code-derived findings. The analysis limits each function to 128 branch states and 4,194,304 dispatch steps. It warns when a budget is exceeded. Opaque mutations, arbitrary wrappers and correlated inputs can remain unresolved.

### Correlated runtime examples

Use *scenarios* when inputs belong together. For example, these records keep each count paired with its index.

~~~json
{
  "version": 1,
  "inputs": [{
    "file": "app.py",
    "function": "handle",
    "scenarios": [
      {"parameters": {"count": [1], "index": [2]}},
      {"parameters": {"count": [4], "index": [5]}}
    ]
  }]
}
~~~

The scanner never combines count 4 with index 2 across these records. Include 1–16 independent records per function and place all example fields inside them. Use one value for each correlated field. Records share a review budget in input order. A partial-analysis warning means later scenarios may be incomplete. Repeated hits produce one advisory per call site.

### Check callbacks and registration loops

CG-040 flags an async function passed to a synchronous event-loop callback API. The loop calls the function and leaves the returned coroutine unawaited. It also flags attempts to start another loop from these callbacks.

~~~python
import asyncio

async def refresh():
    await asyncio.sleep(0)

async def main():
    asyncio.get_running_loop().call_soon(refresh)  # CG-040
~~~

If the caller should wait for completion, replace the registration with *await refresh()*. For concurrent work, create and retain a task or use a TaskGroup. This decision stays manual. Run *cguard explain CG-040* for guidance.

The scanner checks call_soon, call_later, call_at and call_soon_threadsafe on recognized loops. It follows direct callback aliases, simple forwarding helpers and selected partial applications. It tracks local dictionary writes, updates, deletion, pop, clear and setdefault. Literal lists and tuples of up to 524,288 items by default are analyzed in order, including key and callback pairs. The scanner also recognizes bounded ranges and simple enumerate, zip and reversed loops. Nested loops share a default 524,288-iteration budget, counting both outer and inner steps. For static ranges containing only constant assignments, pass statements and similarly simple nested ranges, the scanner computes the final bindings directly. For a single comparison of the loop index with an integer literal, the scanner can also summarize branches that write constants. It checks the endpoints and any matching interior index. More complex conditions use bounded simulation when their inputs are known. Dispatch tables support up to 256 entries. If exploration runs out of budget, the scanner discards incomplete dispatch proofs. The separate limit on alternative targets stays at 32. Unknown iteration counts invalidate bindings that may change. Use *--review-dispatch* to review conflicting targets.

### Choosing a loop budget

Run *cguard scan . --max-loop-iterations 524288* for deeper simulation. To set the project default, put *max_loop_iterations = 524288* under *[tool.cguard]* in pyproject.toml. The CLI takes precedence. Values must be integers between 1 and 1,048,576. Larger caps can increase scan time. Independent limits on expression steps and branch states still apply.

### Dependent loops

The scanner can compute some loop results without visiting every iteration. It handles integer sums of degree up to three, paired counters such as `x += i` followed by `y += x`, and rectangular or triangular sums with supported bounds. For example, this loop has nearly half a trillion inner iterations.

~~~python
async def handle():
    n = 0
    for i in range(1_000_000):
        for j in range(i):
            n += i * j
    key = "run" if n > 0 else "sleep"
    getattr(asyncio, key)(work())  # CG-037
~~~

For other loops, the scanner uses bounded simulation when possible. This includes selected forms of `itertools.chain`, `pairwise`, `repeat` and `islice` over known inputs. Here the final pair selects the unsafe runner.


~~~python
async def handle():
    key = "sleep"
    for i in range(400):
        for j in range(i):
            if i + j == 797:
                key = "run"
    getattr(asyncio, key)(work())  # CG-037
~~~

The inner loop visits 79,800 pairs. Only the last pair selects the nested event loop. The scanner can also track tuple swaps, floor division, modulo and leading index guards that break or continue. It computes simple integer sums directly when the loop body only adds or subtracts a constant or the index. It can also sum integer expressions like `2*i + 1` and check whether a pair in a triangular loop can reach a fixed sum. These shortcuts require a single supported update and exact bounds. Other recurrences remain subject to the shared work limits.

The scanner follows imported itertools.product calls with up to eight positions over known ranges and simple literal sequences. For range loops, a deterministic break or continue guard may follow simple assignments. Strict zip inputs of different known lengths prevent normal exhaustion when there is no break.

### Review ambiguous callbacks

~~~python
import atexit

async def flush():
    await client.flush()

def register(use_remote):
    callback = flush if use_remote else flush_local
    atexit.register(callback)
~~~

Run `cguard scan . --review-dispatch` to see CG-042 when a synchronous API could receive a local coroutine function. Review the definition and registration sites before changing scheduling. Use `--select-rule CG-042` to make this check blocking. The scanner considers conditional expressions, adjacent assignments and simple inline lists, tuples and string-key dictionaries. It also follows choices through partial applications, inline dictionary lookups with defaults, and imported `random.choice` calls on literal sequences. It recognizes conditional future completion handlers, dictionary unions, and adjacent saved registry lookups such as `handlers.get(key, fallback)`. It cannot determine every runtime choice or infer arbitrary third-party contracts.

### Check third-party callback contracts

CG-041 reports a known local coroutine function passed to a synchronous registration API. Built-in checks include SQLAlchemy event.listen, Requests response hooks, atexit.register, signal.signal, weakref.finalize, threading.Timer and threading.Thread. CG-040 also checks add_done_callback on recognized asyncio tasks and futures.

For an application-specific library, declare the callback position or keyword in pyproject.toml. Only declare APIs that invoke callbacks synchronously.

~~~toml
[tool.cguard.sync_callbacks]
"vendor.events.subscribe" = 1
"vendor.jobs.register" = "handler"
~~~

The first entry checks the second positional argument of *subscribe(topic, callback)*. The second checks *register(handler=callback)*. The scanner follows import aliases without loading the vendor library. Decorated handlers and unknown wrappers can remain unresolved. Run *cguard explain CG-041* for manual guidance.

Direct calls to simple local or imported setup helpers can now update known dictionary slots. Earlier findings survive a later escape to unknown code. If the mapping could have changed, use *--review-dispatch* to inspect previously known risky targets. Unknown code can install new targets the scanner cannot predict.

### Avoid starting a second event loop

CG-037 flags synchronous loop entry inside an async function. For example, `return asyncio.run(fetch())` can raise `RuntimeError` when a loop is already running. Use `return await fetch()` to run the operation on the current loop. Run `cguard explain CG-037` for a paired example.

CG-026 recognizes that a TaskGroup retains its tasks. CG-036 also follows coroutine consumption through `asyncio.shield`, `asyncio.ensure_future`, and awaited `asyncio.wait_for` calls. When several callers need the same result, retain a task and await that task.

### SQLAlchemy example

Two requests can read the same wallet balance, each subtract an amount, and then overwrite each other’s update:

```python
async def withdraw(session, wallet_id, amount):
    wallet = await session.get(Wallet, wallet_id)
    wallet.balance -= amount
    await session.commit()
```

`cguard scan` reports **CG-001** at the database read. Depending on the database and transaction, a row lock or an atomic SQL update can protect the operation.

## Contributing

```sh
python -m pip install -e ".[dev]"
pytest
ruff check .
mypy --strict .
```

Browse the [example projects](./examples), [open an issue](https://github.com/AyushkhatiDev/concurrency-guard/issues), or review the [release history on PyPI](https://pypi.org/project/concurrency-guard/#history).
