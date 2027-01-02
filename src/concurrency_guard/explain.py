"""Short code examples for the built-in rule reference."""
from __future__ import annotations

from concurrency_guard.report import AUTO_FIXABLE_RULES
from concurrency_guard.sarif import RULE_REGISTRY

# Snippets assume the enclosing application supplies the named clients and helpers.
EXAMPLES = {
    "CG-042": ("async def close(): pass\natexit.register(close if flag else sync_close)",
               "atexit.register(sync_close)"),
    "CG-041": ("async def close(): pass\natexit.register(close)", "def close(): pass\natexit.register(close)"),
    "CG-040": ("async def job():\n    asyncio.get_running_loop().call_soon(job)",
               "async def main():\n    await job()"),
    "CG-038": ("async def job(key):\n    return {'a': asyncio.run, 'b': safe}[key](work())",
               "async def job(key):\n    return await work()"),
    "CG-039": ("async def job(key):\n    getattr(asyncio, key)(work())",
               "async def job(key):\n    await work()"),
    "CG-001": ("row = await db.get(Account, key)", "row = await db.get(Account, key, with_for_update=True)"),
    "CG-002": ("await charge(order)", "await charge(order, idempotency_key=order.id)"),
    "CG-003": ("rows = [await db.get(Item, key) for key in keys]", "rows = await db.scalars(select(Item).where(Item.id.in_(keys)))"),
    "CG-004": ("if not exists(key): insert(key)", "insert_on_conflict_do_nothing(key)  # unique constraint on key"),
    "CG-005": ("charge(order)", "charge(order, idempotency_key=order.id)"),
    "CG-006": ("value = counts[key]\nawait work()\ncounts[key] = value + 1", "await work()\nasync with lock:\n    counts[key] += 1"),
    "CG-007": ("shared.extend(batch)", "with lock:\n    shared.extend(batch)"),
    "CG-008": ("counts[key] += 1", "with lock:\n    counts[key] += 1"),
    "CG-009": ("path.write_text(content)", "atomic_write_text(path, content)"),
    "CG-010": ("open('/tmp/job.tmp', 'w')", "tempfile.NamedTemporaryFile()"),
    "CG-011": ("if not r.exists(key): r.set(key, value)", "r.set(key, value, nx=True)"),
    "CG-012": ("value = memcache.get(key)\nmemcache.set(key, value + 1)", "memcache.incr(key, 1)"),
    "CG-013": ("with lock_b, lock_a: update()", "with lock_a, lock_b: update()  # same order in every thread"),
    "CG-014": ("worker.update_shared()", "with shared_lock:\n    worker.update_shared()"),
    "CG-015": ("alias = shared\nalias[key] += 1", "with lock:\n    shared[key] += 1"),
    "CG-016": ("row = Item.objects.get(pk=key)", "with transaction.atomic():\n    row = Item.objects.select_for_update().get(pk=key)\n    update(row)"),
    "CG-017": ("row.count += 1\nrow.save()", "Item.objects.filter(pk=key).update(count=F('count') + 1)"),
    "CG-018": ("r.delete(lock_key)", "lock.release()  # client atomically verifies ownership"),
    "CG-019": ("tasks.add_task(work, request_session)", "tasks.add_task(work_with_own_session, item_id)"),
    "CG-020": ("async with lock:\n    data = await fetch()", "data = await fetch()\nasync with lock:\n    apply(data)"),
    "CG-021": ("with lock:\n    yield shared[key]", "with lock:\n    value = shared[key]\nyield value"),
    "CG-022": ("notify.delay(pk)\ntransaction.commit()", "transaction.on_commit(lambda: notify.delay(pk))"),
    "CG-023": ("send_payment(amount)", "send_payment(amount, idempotency_key=job.id)"),
    "CG-024": ("async with db.begin():\n    data = await fetch()", "data = await fetch()\nasync with db.begin():\n    db.add(Row(data=data))"),
    "CG-025": ("time.sleep(1)", "await asyncio.sleep(1)"),
    "CG-026": ("asyncio.create_task(work())", "async with asyncio.TaskGroup() as group:\n    group.create_task(work())"),
    "CG-027": ("if not r.get(key): r.set(key, value)", "r.set(key, value, nx=True)"),
    "CG-028": ("if flag: lock_row()\nmutate_row()", "lock_row()\nmutate_row()"),
    "CG-029": ("with second, first: update()", "with first, second: update()  # project-wide order"),
    "CG-030": ("before = shared[key]\nawait work()\nshared[key] = before + 1", "await work()\nasync with lock:\n    shared[key] += 1"),
    "CG-031": ("await asyncio.gather(load(db), save(db))", "async with factory() as reader, factory() as writer:\n    await asyncio.gather(load(reader), save(writer))"),
    "CG-032": ("async with lock:\n    async with lock: update()", "async with lock:\n    update()"),
    "CG-037": ("async def job():\n    return asyncio.run(work())", "async def job():\n    return await work()"),
    "CG-036": ("pending = work()\nawait pending\nawait pending", "task = asyncio.create_task(work())\nawait task\nawait task"),
    "CG-035": ("async def flush(): pass\nasync def finish(): flush()", "async def flush(): pass\nasync def finish(): await flush()"),
    "CG-034": ("async with factory() as db:\n    asyncio.create_task(work(db))", "async with factory() as db:\n    async with asyncio.TaskGroup() as group:\n        group.create_task(work(db))"),
    "CG-033": ("try: await work()\nexcept asyncio.CancelledError: pass", "try: await work()\nexcept asyncio.CancelledError:\n    await cleanup()\n    raise"),
}

IMPACT = {
    "CG-042": "A runtime choice may pass an async handler to a synchronous API. Review each branch.",
    "CG-041": "A synchronous hook can discard a coroutine without running its body. Review the API contract.",
    "CG-040": "The loop invokes callbacks synchronously. It cannot await a coroutine return or start another loop.",
    "CG-038": "A selector can start a nested loop or discard a task. Use --review-dispatch to inspect alternatives.",
    "CG-039": "An offline example suggests a scheduling hazard. Review --runtime-inputs examples before changing code.",
    "CG-028": "A branch can reach a write without locking the row, losing another transaction's update.",
    "CG-029": "Workers acquiring the same pair in opposite orders can wait forever.",
    "CG-030": "Another coroutine can change the value while this task is suspended.",
    "CG-031": "An AsyncSession owns mutable transaction state. Overlapping operations can interrupt a flush or commit.",
    "CG-032": "The task waits for a lock that only it can release.",
    "CG-037": "Starting another event loop in the same thread can raise RuntimeError before the operation runs.",
    "CG-036": "A native coroutine is single-use. Reusing it can raise RuntimeError and interrupt the caller.",
    "CG-035": "Calling an async function creates a coroutine object. Discarding it skips its work.",
    "CG-034": "The session can close or release its transaction while a scheduled task still uses it.",
    "CG-033": "A task can continue after cancellation, delaying shutdown or a TaskGroup exit.",
}


def list_supported_rules() -> list[str]:
    """Return sorted rule IDs registered in the built-in SARIF registry."""
    return sorted(RULE_REGISTRY)


def list_auto_fixable_rules() -> list[str]:
    """Return sorted rule IDs supported by automated LibCST patching."""
    return sorted(AUTO_FIXABLE_RULES)


def format_rule_summary() -> str:
    """Return a multi-line summary index of all built-in ConcurrencyGuard rules."""
    rows: list[str] = []
    for rid in list_supported_rules():
        desc = RULE_REGISTRY[rid]["shortDescription"]["text"]
        rows.append(f"{rid}  {desc}")
    return "\n".join(rows)


def explain_rule(rule_id: str) -> str:
    normalized = rule_id.strip().upper()
    meta = RULE_REGISTRY[normalized]
    unsafe, safe = EXAMPLES[normalized]
    cwes = ", ".join(tag.upper() for tag in meta["properties"]["tags"] if tag.startswith("cwe-"))
    fix = "available for eligible sites" if normalized in AUTO_FIXABLE_RULES else "manual"
    why = IMPACT.get(normalized, meta["fullDescription"]["text"])
    return (f"{normalized}  {meta['shortDescription']['text']}  {cwes}\n\n{why}\n\n"
            f"Unsafe example\n{unsafe}\n\nSafe example\n{safe}\n\nAutofix: {fix}")
