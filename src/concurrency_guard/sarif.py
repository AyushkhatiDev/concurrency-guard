"""OASIS SARIF v2.1.0 serializer and rule metadata registry for GitHub Code Scanning."""

from __future__ import annotations

import copy
import hashlib
import json
import re
from pathlib import Path
from typing import TYPE_CHECKING, Any, Optional, Union

from concurrency_guard import __version__

if TYPE_CHECKING:
    from concurrency_guard.scanner.ast_rules import ASTFinding

SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
TOOL_NAME = "ConcurrencyGuard"
TOOL_INFO_URI = "https://concurrencyguard.dev"

# Comprehensive CWE-362 Concurrency & Race-Condition Rule Registry (CG-001 through CG-027)
RULE_REGISTRY: dict[str, dict[str, Any]] = {
    "CG-001": {
        "id": "CG-001",
        "name": "UnlockedReadModifyWriteRace",
        "shortDescription": {"text": "Unlocked Read-Modify-Write Race Condition"},
        "fullDescription": {
            "text": (
                "A database record is retrieved via select() or db.get(), mutated in memory, "
                "and committed without row-level locking (with_for_update), allowing concurrent "
                "requests to overwrite state and cause lost updates."
            )
        },
        "helpUri": "https://concurrencyguard.dev/rules/CG-001",
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "tags": ["security", "concurrency", "race-condition", "cwe-362", "database", "sqlalchemy"],
            "precision": "high",
            "security-severity": "8.5",
        },
    },
    "CG-002": {
        "id": "CG-002",
        "name": "MissingIdempotencyGuard",
        "shortDescription": {"text": "Missing Idempotency Guard on Mutating POST Route"},
        "fullDescription": {
            "text": (
                "A mutating HTTP POST route performs database writes or credit transfers without "
                "an Idempotency-Key header check, risking duplicate financial operations on client retry."
            )
        },
        "helpUri": "https://concurrencyguard.dev/rules/CG-002",
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "tags": ["security", "concurrency", "idempotency", "cwe-362", "fastapi"],
            "precision": "high",
            "security-severity": "7.5",
        },
    },
    "CG-003": {
        "id": "CG-003",
        "name": "AsyncLoopQueryExplosion",
        "shortDescription": {"text": "Async Loop N+1 Query Explosion"},
        "fullDescription": {
            "text": (
                "Database queries executed iteratively inside async loops exhaust connection pool "
                "capacity and cause severe latency spikes under concurrent loads."
            )
        },
        "helpUri": "https://concurrencyguard.dev/rules/CG-003",
        "defaultConfiguration": {"level": "warning"},
        "properties": {
            "tags": ["performance", "concurrency", "async", "database", "cwe-400"],
            "precision": "high",
            "security-severity": "5.0",
        },
    },
    "CG-004": {
        "id": "CG-004",
        "name": "CheckThenActUniquenessRace",
        "shortDescription": {"text": "Check-Then-Act Uniqueness Race Condition"},
        "fullDescription": {
            "text": (
                "Checking for record existence before an insert without database unique constraints "
                "or IntegrityError transaction recovery creates a race window permitting duplicates."
            )
        },
        "helpUri": "https://concurrencyguard.dev/rules/CG-004",
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "tags": ["security", "concurrency", "race-condition", "cwe-362", "database"],
            "precision": "high",
            "security-severity": "7.0",
        },
    },
    "CG-005": {
        "id": "CG-005",
        "name": "NonIdempotentCeleryRetry",
        "shortDescription": {"text": "Non-Idempotent Celery Retry Task"},
        "fullDescription": {
            "text": (
                "A retrying Celery task performs side effects without a detected idempotency guard. "
                "Repeated execution can duplicate effects. Late acknowledgment controls message delivery."
            )
        },
        "helpUri": "https://concurrencyguard.dev/rules/CG-005",
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "tags": ["reliability", "concurrency", "celery", "idempotency", "cwe-362"],
            "precision": "high",
            "security-severity": "7.0",
        },
    },
    "CG-006": {
        "id": "CG-006",
        "name": "AsyncSharedStateMutation",
        "shortDescription": {"text": "Unsynchronized Async Shared-State Mutation"},
        "fullDescription": {
            "text": (
                "Coroutines mutating module-level collections outside an active async with lock: "
                "context risk corrupted collection internals and lost updates."
            )
        },
        "helpUri": "https://concurrencyguard.dev/rules/CG-006",
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "tags": ["security", "concurrency", "race-condition", "async", "cwe-362"],
            "precision": "high",
            "security-severity": "7.5",
        },
    },
    "CG-007": {
        "id": "CG-007",
        "name": "ThreadedCollectionMutation",
        "shortDescription": {"text": "Threaded Collection Mutation Without Lock"},
        "fullDescription": {
            "text": (
                "Functions spawned via threading.Thread mutate shared collections without synchronization, "
                "causing non-deterministic memory races."
            )
        },
        "helpUri": "https://concurrencyguard.dev/rules/CG-007",
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "tags": ["security", "concurrency", "race-condition", "threading", "cwe-362"],
            "precision": "high",
            "security-severity": "7.5",
        },
    },
    "CG-008": {
        "id": "CG-008",
        "name": "GenericInMemoryRMWRace",
        "shortDescription": {"text": "Generic In-Memory Read-Modify-Write Race"},
        "fullDescription": {
            "text": (
                "Shared state is read, modified via in-place arithmetic or reassignment, and stored "
                "without synchronization boundaries."
            )
        },
        "helpUri": "https://concurrencyguard.dev/rules/CG-008",
        "defaultConfiguration": {"level": "warning"},
        "properties": {
            "tags": ["concurrency", "race-condition", "cwe-362"],
            "precision": "medium",
            "security-severity": "6.0",
        },
    },
    "CG-009": {
        "id": "CG-009",
        "name": "ConcurrentFileOverwriteRace",
        "shortDescription": {"text": "Concurrent File Overwrite Race"},
        "fullDescription": {
            "text": (
                "Multiple worker processes writing to the same filesystem path without file locks "
                "risk truncated or corrupted files."
            )
        },
        "helpUri": "https://concurrencyguard.dev/rules/CG-009",
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "tags": ["security", "concurrency", "race-condition", "filesystem", "cwe-362"],
            "precision": "high",
            "security-severity": "6.5",
        },
    },
    "CG-010": {
        "id": "CG-010",
        "name": "PredictableTempfileCollision",
        "shortDescription": {"text": "Predictable Temporary File Collision"},
        "fullDescription": {
            "text": (
                "Using fixed or predictable filenames in shared temporary directories opens symlink "
                "and collision race attack vectors (CWE-377)."
            )
        },
        "helpUri": "https://concurrencyguard.dev/rules/CG-010",
        "defaultConfiguration": {"level": "warning"},
        "properties": {
            "tags": ["security", "concurrency", "tempfile", "cwe-377", "cwe-362"],
            "precision": "medium",
            "security-severity": "5.5",
        },
    },
    "CG-011": {
        "id": "CG-011",
        "name": "RedisCheckThenActRace",
        "shortDescription": {"text": "Redis Check-Then-Act Race Condition"},
        "fullDescription": {
            "text": (
                "Non-atomic Redis get followed by set without transactions or Lua scripts allows "
                "concurrent requests to override state non-atomically."
            )
        },
        "helpUri": "https://concurrencyguard.dev/rules/CG-011",
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "tags": ["security", "concurrency", "redis", "race-condition", "cwe-362"],
            "precision": "high",
            "security-severity": "7.5",
        },
    },
    "CG-012": {
        "id": "CG-012",
        "name": "NonAtomicCacheInvalidation",
        "shortDescription": {"text": "Non-Atomic Memcached Read and Write"},
        "fullDescription": {
            "text": (
                "A Memcached get followed by set can overwrite another worker’s update. "
                "Use atomic counter operations or compare-and-swap."
            )
        },
        "helpUri": "https://concurrencyguard.dev/rules/CG-012",
        "defaultConfiguration": {"level": "warning"},
        "properties": {
            "tags": ["concurrency", "cache", "cwe-362"],
            "precision": "medium",
            "security-severity": "5.0",
        },
    },
    "CG-013": {
        "id": "CG-013",
        "name": "LockOrderInversionDeadlock",
        "shortDescription": {"text": "Potential Deterministic Lock-Order Deadlock"},
        "fullDescription": {
            "text": (
                "Nested locks acquired in conflicting order across execution paths lead to "
                "deterministic deadlock when routines execute concurrently."
            )
        },
        "helpUri": "https://concurrencyguard.dev/rules/CG-013",
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "tags": ["concurrency", "deadlock", "threading", "cwe-833"],
            "precision": "high",
            "security-severity": "7.5",
        },
    },
    "CG-014": {
        "id": "CG-014",
        "name": "InterProceduralCallChainRace",
        "shortDescription": {"text": "Inter-Procedural Shared-State Call-Chain Race"},
        "fullDescription": {
            "text": (
                "Public entry point calls a function whose transitive call chain reaches an "
                "unguarded shared-state mutation across module boundaries."
            )
        },
        "helpUri": "https://concurrencyguard.dev/rules/CG-014",
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "tags": ["security", "concurrency", "race-condition", "inter-procedural", "cwe-362"],
            "precision": "high",
            "security-severity": "7.0",
        },
    },
    "CG-015": {
        "id": "CG-015",
        "name": "TaintedSharedStateMutation",
        "shortDescription": {"text": "Tainted Shared State Mutation"},
        "fullDescription": {
            "text": (
                "A local variable referencing shared state is mutated without concurrency controls."
            )
        },
        "helpUri": "https://concurrencyguard.dev/rules/CG-015",
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "tags": ["security", "concurrency", "race-condition", "taint", "cwe-362"],
            "precision": "high",
            "security-severity": "7.0",
        },
    },
    "CG-016": {
        "id": "CG-016",
        "name": "DjangoUnlockedReadModifyWrite",
        "shortDescription": {"text": "Django ORM Unlocked Read-Modify-Write Race"},
        "fullDescription": {
            "text": (
                "Django model fetched via objects.get() is mutated and saved without "
                "select_for_update() inside transaction.atomic(), causing lost updates."
            )
        },
        "helpUri": "https://concurrencyguard.dev/rules/CG-016",
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "tags": ["security", "concurrency", "race-condition", "django", "cwe-362"],
            "precision": "high",
            "security-severity": "8.0",
        },
    },
    "CG-017": {
        "id": "CG-017",
        "name": "DjangoAtomicFExpressionOptimization",
        "shortDescription": {"text": "Django Non-Atomic Arithmetic on Model Field"},
        "fullDescription": {
            "text": (
                "In-memory arithmetic on Django model field before save() can lose concurrent updates; "
                "use atomic F() expressions instead."
            )
        },
        "helpUri": "https://concurrencyguard.dev/rules/CG-017",
        "defaultConfiguration": {"level": "warning"},
        "properties": {
            "tags": ["concurrency", "django", "f-expression", "cwe-362"],
            "precision": "high",
            "security-severity": "6.0",
        },
    },
    "CG-018": {
        "id": "CG-018",
        "name": "DistributedLockUnsafeRelease",
        "shortDescription": {"text": "Distributed Lock Unsafe Release"},
        "fullDescription": {
            "text": (
                "Releasing a distributed Redis lock via raw delete() can release another worker's lock "
                "if the original lock expired; use a Lua script verifying token ownership."
            )
        },
        "helpUri": "https://concurrencyguard.dev/rules/CG-018",
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "tags": ["security", "concurrency", "redis", "distributed-lock", "cwe-362"],
            "precision": "high",
            "security-severity": "7.5",
        },
    },
    "CG-019": {
        "id": "CG-019",
        "name": "FastAPISessionLeakToBackgroundTask",
        "shortDescription": {"text": "FastAPI DB Session Leak to Background Task"},
        "fullDescription": {
            "text": (
                "Request-scoped database session passed to FastAPI BackgroundTasks outlives the "
                "HTTP request lifecycle, causing use-after-free or concurrent connection errors."
            )
        },
        "helpUri": "https://concurrencyguard.dev/rules/CG-019",
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "tags": ["concurrency", "fastapi", "session-leak", "cwe-362"],
            "precision": "high",
            "security-severity": "7.0",
        },
    },
    "CG-020": {
        "id": "CG-020",
        "name": "UnboundedLockAcrossNetworkIO",
        "shortDescription": {"text": "Unbounded Lock Held Across Network I/O"},
        "fullDescription": {
            "text": (
                "Holding a concurrency lock or open transaction during outbound HTTP/network I/O "
                "causes connection starvation and cascading thread exhaustion."
            )
        },
        "helpUri": "https://concurrencyguard.dev/rules/CG-020",
        "defaultConfiguration": {"level": "warning"},
        "properties": {
            "tags": ["concurrency", "performance", "lock-contention", "cwe-400"],
            "precision": "medium",
            "security-severity": "5.5",
        },
    },
    "CG-021": {
        "id": "CG-021",
        "name": "GeneratorLockLeak",
        "shortDescription": {"text": "Generator Lock Leak Across Yield"},
        "fullDescription": {
            "text": (
                "Yielding values inside a with lock: context manager suspends generator execution "
                "while leaving the lock held indefinitely across external consumer iterations."
            )
        },
        "helpUri": "https://concurrencyguard.dev/rules/CG-021",
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "tags": ["concurrency", "generator", "deadlock", "cwe-833", "cwe-362"],
            "precision": "high",
            "security-severity": "7.5",
        },
    },
    "CG-022": {
        "id": "CG-022",
        "name": "PrematureTaskDispatchBeforeCommit",
        "shortDescription": {"text": "Premature Background Task Dispatch Before Commit"},
        "fullDescription": {
            "text": (
                "A background task is dispatched (.delay(), .apply_async(), .send(), add_task()) "
                "before the enclosing database transaction has committed. If the transaction "
                "rolls back or the commit is delayed, the worker task operates on stale or "
                "non-existent data (Transactional Outbox Race)."
            )
        },
        "helpUri": "https://concurrencyguard.dev/rules/CG-022",
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "tags": ["security", "concurrency", "race-condition", "celery", "cwe-362"],
            "precision": "high",
            "security-severity": "8.0",
        },
    },
    "CG-023": {
        "id": "CG-023",
        "name": "NonIdempotentRetryableWorkerTask",
        "shortDescription": {"text": "Non-Idempotent Retryable Worker Task"},
        "fullDescription": {
            "text": (
                "A Celery/Dramatiq/ARQ worker task configured with retries (acks_late, "
                "autoretry_for, max_retries) performs state mutations and DB commits without "
                "idempotency guards (row lock, deduplication key, or IntegrityError handling), "
                "causing duplicate side effects on task retry after worker crash or timeout."
            )
        },
        "helpUri": "https://concurrencyguard.dev/rules/CG-023",
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "tags": ["security", "concurrency", "celery", "idempotency", "cwe-362", "cwe-662"],
            "precision": "high",
            "security-severity": "8.0",
        },
    },
    "CG-024": {
        "id": "CG-024",
        "name": "ExternalIOInsideDBTransaction",
        "shortDescription": {"text": "External Network I/O Inside Open Database Transaction"},
        "fullDescription": {
            "text": (
                "An external HTTP/RPC call (requests, httpx, aiohttp, stripe, urllib) is "
                "executed inside an active database transaction (transaction.atomic(), "
                "session.begin(), or while holding row locks via with_for_update()). "
                "Unpredictable external network latency holds DB connections and row locks "
                "open, causing connection pool exhaustion and production deadlocks."
            )
        },
        "helpUri": "https://concurrencyguard.dev/rules/CG-024",
        "defaultConfiguration": {"level": "warning"},
        "properties": {
            "tags": ["concurrency", "performance", "lock-contention", "cwe-662", "cwe-400"],
            "precision": "high",
            "security-severity": "7.0",
        },
    },
    "CG-025": {
        "id": "CG-025",
        "name": "BlockingAsyncCall",
        "shortDescription": {"text": "Blocking Call Inside async def (Event-Loop Starvation)"},
        "fullDescription": {
            "text": (
                "A synchronous blocking call (time.sleep, requests, urllib, subprocess) is "
                "executed directly inside an async coroutine without offloading to a thread "
                "or executor. This halts the single-threaded asyncio event loop, starving "
                "all concurrent tasks and degrading throughput."
            )
        },
        "helpUri": "https://concurrencyguard.dev/rules/CG-025",
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "tags": ["performance", "concurrency", "asyncio", "event-loop", "cwe-400"],
            "precision": "high",
            "security-severity": "7.5",
        },
    },
    "CG-026": {
        "id": "CG-026",
        "name": "OrphanBackgroundTask",
        "shortDescription": {"text": "Unreferenced / Orphan Asyncio Background Task"},
        "fullDescription": {
            "text": (
                "An asyncio task is created via asyncio.create_task() or loop.create_task() "
                "as a bare expression without retaining a strong reference. The Python runtime "
                "garbage collector may destroy unreferenced tasks mid-execution, causing "
                "silent task termination and dropped work."
            )
        },
        "helpUri": "https://concurrencyguard.dev/rules/CG-026",
        "defaultConfiguration": {"level": "warning"},
        "properties": {
            "tags": ["concurrency", "asyncio", "reliability", "cwe-662"],
            "precision": "high",
            "security-severity": "6.5",
        },
    },
    "CG-027": {
        "id": "CG-027",
        "name": "RedisCheckThenSetRace",
        "shortDescription": {"text": "Non-Atomic Redis Check-Then-Set Race"},
        "fullDescription": {
            "text": (
                "A Redis get operation is followed by a conditional check and a Redis set "
                "operation without atomic guards (nx=True, xx=True), transaction pipeline, "
                "or distributed lock. Concurrent distributed workers can read stale values "
                "and overwrite each other's updates."
            )
        },
        "helpUri": "https://concurrencyguard.dev/rules/CG-027",
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "tags": ["concurrency", "distributed", "redis", "race-condition", "cwe-362"],
            "precision": "high",
            "security-severity": "8.0",
        },
    },
}


for _id, _name, _title, _cwe in (
    ("CG-028", "PartialPathUnlockedMutation", "Partial-path unlocked mutation", "cwe-362"),
    ("CG-029", "CrossFileLockOrderInversion", "Cross-file lock-order inversion", "cwe-833"),
    ("CG-030", "AsyncSharedStateAcrossAwait", "Shared-state mutation across await", "cwe-362"),
    ("CG-031", "SharedAsyncSession", "Concurrent AsyncSession sharing", "cwe-362"),
    ("CG-032", "AsyncLockSelfDeadlock", "Non-reentrant async lock self-deadlock", "cwe-833"),
    ("CG-042", "AmbiguousCallback", "Possible coroutine callback on a synchronous API", "cwe-664"),
    ("CG-041", "AsyncSynchronousHook", "Coroutine registered as synchronous hook", "cwe-664"),
    ("CG-040", "InvalidLoopCallback", "Incompatible synchronous event-loop callback", "cwe-664"),
    ("CG-038", "MixedDispatch", "Potentially unsafe dispatch target", "cwe-664"),
    ("CG-039", "ScenarioDispatch", "Possible unsafe operation under supplied inputs", "cwe-664"),
    ("CG-037", "NestedEventLoop", "Synchronous event loop entry inside async code", "cwe-664"),
    ("CG-036", "ReusedNativeCoroutine", "Native coroutine object consumed more than once", "cwe-672"),
    ("CG-035", "DiscardedCoroutine", "Coroutine object discarded before execution", "cwe-252"),
    ("CG-034", "AsyncSessionTaskLifetime", "Task may outlive async session scope", "cwe-664"),
    ("CG-033", "SwallowedCancellation", "Swallowed asyncio cancellation", "cwe-662"),
):
    RULE_REGISTRY[_id] = {
        "id": _id, "name": _name, "helpUri": f"https://concurrencyguard.dev/rules/{_id}", "shortDescription": {"text": _title},
        "fullDescription": {"text": _title + "."},
        "defaultConfiguration": {"level": "error"},
        "properties": {"tags": ["concurrency", _cwe], "precision": "high"},
    }


for _review in ("CG-038", "CG-039", "CG-042"):
    RULE_REGISTRY[_review]["defaultConfiguration"]["level"] = "note"
    RULE_REGISTRY[_review]["properties"]["precision"] = "low"


def normalize_sarif_uri(filename: str, workspace_root: Optional[Union[Path, str]] = None) -> str:
    """Normalize a file path to a POSIX-compliant URI relative to the workspace root.

    Handles Windows backslashes, absolute paths, and relative paths deterministically.
    """
    clean_str = filename.replace("\\", "/").strip()
    if not clean_str:
        return "<unknown>"
    path_obj = Path(clean_str)

    if workspace_root is not None:
        try:
            root_path = Path(workspace_root).resolve()
            if path_obj.is_absolute():
                rel = path_obj.resolve().relative_to(root_path)
                return rel.as_posix()
            # If path_obj is relative, check if resolving against root makes sense
            resolved = (root_path / path_obj).resolve()
            rel = resolved.relative_to(root_path)
            return rel.as_posix()
        except (ValueError, OSError):
            pass

    if path_obj.is_absolute():
        try:
            cwd = Path.cwd().resolve()
            rel = path_obj.resolve().relative_to(cwd)
            return rel.as_posix()
        except (ValueError, OSError):
            pass

    # Clean up redundant ./ or slashes
    posix_str = path_obj.as_posix()
    while posix_str.startswith("./"):
        posix_str = posix_str[2:]
    return posix_str.lstrip("/") if path_obj.is_absolute() else posix_str


def compute_primary_location_hash(rule_id: str, uri: str, start_line: int, message: str) -> str:
    """Compute stable SHA-256 fingerprint for GitHub Code Scanning alert tracking across commits."""
    content = f"{rule_id}:{uri}:{start_line}:{message}"
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def map_confidence_to_level(confidence: str, rule_id: str) -> str:
    """Map ASTFinding confidence to SARIF result level ('error', 'warning', 'note')."""
    conf = confidence.strip().upper()
    if conf == "HIGH":
        return "error"
    elif conf == "MEDIUM":
        return "warning"
    elif conf == "LOW":
        return "note"

    # Fallback to rule default if confidence string is unexpected
    rule_meta = RULE_REGISTRY.get(rule_id)
    if rule_meta:
        return str(rule_meta.get("defaultConfiguration", {}).get("level", "error"))
    return "error"


_SARIF_LEVELS = {"none", "note", "warning", "error"}
_RULE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
_CWE_URI = re.compile(r"https://cwe\.mitre\.org/data/definitions/[1-9][0-9]*\.html")


def _validate_rule_metadata(rule_id: str, metadata: dict[str, Any]) -> None:
    if not _RULE_ID.fullmatch(rule_id) or metadata.get("id") != rule_id:
        raise ValueError(f"Invalid SARIF rule identifier: {rule_id!r}")
    if metadata.get("defaultConfiguration", {}).get("level") not in _SARIF_LEVELS:
        raise ValueError(f"Invalid SARIF level for {rule_id}")
    uris = [metadata.get("helpUri", "")]
    for tag in metadata.get("properties", {}).get("tags", []):
        if tag.lower().startswith("cwe-") and not re.fullmatch(r"cwe-[1-9][0-9]*", tag, re.IGNORECASE):
            raise ValueError(f"Invalid CWE tag for {rule_id}: {tag!r}")
        if "cwe.mitre.org" in tag.lower():
            uris.append(tag)
    for uri in uris:
        if "cwe.mitre.org" in uri.lower() and not _CWE_URI.fullmatch(uri):
            raise ValueError(f"Invalid CWE URI for {rule_id}: {uri!r}")


def get_rule_metadata(rule_id: str) -> dict[str, Any]:
    """Return spec-compliant SARIF rule definition or generate a fallback for custom rules."""
    if rule_id in RULE_REGISTRY:
        return copy.deepcopy(RULE_REGISTRY[rule_id])

    return {
        "id": rule_id,
        "name": f"CustomRule_{rule_id}",
        "shortDescription": {"text": f"Concurrency Guard custom rule {rule_id}"},
        "fullDescription": {"text": f"Static concurrency verification rule {rule_id}."},
        "helpUri": f"https://concurrencyguard.dev/rules/{rule_id}",
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "tags": ["security", "concurrency", "race-condition", "cwe-362"],
            "precision": "high",
        },
    }


def findings_to_sarif(
    findings: list[ASTFinding],
    workspace_root: Optional[Union[Path, str]] = None,
) -> dict[str, Any]:
    """Convert a list of ASTFinding instances into an OASIS SARIF v2.1.0 compliant log dictionary."""
    # Ensure all active rules are included in the driver rules metadata array
    # Rules list includes built-in registry rules and any custom rule IDs present in findings
    seen_rule_ids: set[str] = set(RULE_REGISTRY.keys())
    for f in findings:
        seen_rule_ids.add(f.rule_id)

    rules_list: list[dict[str, Any]] = [
        get_rule_metadata(rid) for rid in sorted(seen_rule_ids)
    ]

    plugin_metadata = {finding.rule_id: finding for finding in findings if finding.cwe is not None}
    for metadata in rules_list:
        plugin_finding = plugin_metadata.get(metadata["id"])
        if plugin_finding is not None and metadata["id"] not in RULE_REGISTRY:
            cwe_tag = (plugin_finding.cwe or "").strip()
            metadata["properties"]["tags"] = ["concurrency", cwe_tag] if cwe_tag else ["concurrency"]
            metadata["defaultConfiguration"]["level"] = map_confidence_to_level(
                plugin_finding.confidence, plugin_finding.rule_id
            )

    for rule_id, metadata in zip(sorted(seen_rule_ids), rules_list):
        _validate_rule_metadata(rule_id, metadata)

    results: list[dict[str, Any]] = []

    for finding in findings:
        uri = normalize_sarif_uri(finding.filename, workspace_root=workspace_root)
        start_line = max(1, finding.lineno)

        # 1-based start column
        if finding.col_offset is not None and finding.col_offset >= 0:
            start_col = finding.col_offset + 1
        else:
            start_col = 1

        # 1-based end line
        if finding.end_lineno is not None and finding.end_lineno >= start_line:
            end_line = finding.end_lineno
        else:
            end_line = start_line

        end_col = start_col + 1

        level = map_confidence_to_level(finding.confidence, finding.rule_id)
        line_hash = compute_primary_location_hash(finding.rule_id, uri, start_line, finding.message)

        result_obj: dict[str, Any] = {
            "ruleId": finding.rule_id,
            "level": level,
            "message": {"text": finding.message},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": uri,
                            "uriBaseId": "%SRCROOT%",
                        },
                        "region": {
                            "startLine": start_line,
                            "startColumn": start_col,
                            "endLine": end_line,
                            "endColumn": end_col,
                        },
                    }
                }
            ],
            "partialFingerprints": {
                "primaryLocationLineHash": line_hash,
            },
        }

        if finding.evidence:
            locations = [
                {"location": {
                    "message": {"text": step.message},
                    "physicalLocation": {
                        "artifactLocation": {"uri": normalize_sarif_uri(step.file, workspace_root),
                                             "uriBaseId": "%SRCROOT%"},
                        "region": {"startLine": max(1, step.line), "startColumn": max(0, step.column) + 1},
                    },
                }} for step in finding.evidence
            ]
            result_obj["codeFlows"] = [{"threadFlows": [{"locations": locations}]}]

        # A SARIF fix requires concrete artifact edits. Keep textual advice as metadata.
        hint_text = (finding.suggested_fix_hint or "").strip()
        if hint_text:
            result_obj["properties"] = {"remediation": hint_text}

        results.append(result_obj)

    # Sort results deterministically by (ruleId, uri, startLine, startColumn, message)
    results.sort(
        key=lambda r: (
            r["ruleId"],
            r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            r["locations"][0]["physicalLocation"]["region"]["startLine"],
            r["locations"][0]["physicalLocation"]["region"]["startColumn"],
            r["message"]["text"],
        )
    )

    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "semanticVersion": __version__,
                        "informationUri": TOOL_INFO_URI,
                        "rules": rules_list,
                    }
                },
                "results": results,
            }
        ],
    }


def serialize_sarif(
    findings: list[ASTFinding],
    workspace_root: Optional[Union[Path, str]] = None,
    indent: int = 2,
) -> str:
    """Serialize ASTFindings to a deterministic, formatted SARIF v2.1.0 JSON string."""
    sarif_dict = findings_to_sarif(findings, workspace_root=workspace_root)
    return json.dumps(sarif_dict, indent=indent, sort_keys=True)
