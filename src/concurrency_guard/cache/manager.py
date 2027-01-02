"""SQLite-backed thread-safe incremental scanning cache for Concurrency Guard."""

from __future__ import annotations

import hashlib
import json
import logging
import sqlite3
import sys
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import asdict
from pathlib import Path
from typing import TYPE_CHECKING, Any, Optional, Union

if TYPE_CHECKING:
    from concurrency_guard.scanner.ast_rules import ASTFinding

logger = logging.getLogger(__name__)

DEFAULT_CACHE_FILE = Path(".concurrency_guard_cache.db")


def compute_cache_key(
    file_bytes: bytes,
    scanner_version: str,
    rules_hash: str,
    dependency_digest: Optional[str] = None,
) -> str:
    """Compute SHA-256 hash based on: file_bytes + scanner_version + rules_config_hash + dependency_digest."""
    hasher = hashlib.sha256()
    for component in (file_bytes, scanner_version.encode(), rules_hash.encode(), (dependency_digest or "").encode()):
        hasher.update(len(component).to_bytes(8, "big"))
        hasher.update(component)
    return hasher.hexdigest()


def compute_rules_hash(
    rules_path: Optional[Path] = None,
    custom_rules: Optional[list[dict[str, Any]]] = None,
    config: Optional[Any] = None,
    ignore_pragma: bool = False,
) -> str:
    """Compute deterministic hash for rule and config configuration."""
    hasher = hashlib.sha256()
    if rules_path is not None and rules_path.is_file():
        try:
            hasher.update(rules_path.read_bytes())
            hasher.update(b"\0")
        except OSError:
            pass
    if custom_rules is not None:
        try:
            hasher.update(json.dumps(custom_rules, sort_keys=True).encode("utf-8"))
            hasher.update(b"\0")
        except (TypeError, ValueError):
            pass
    if config is not None:
        if hasattr(config, "deterministic_hash"):
            hasher.update(config.deterministic_hash().encode("utf-8"))
        elif isinstance(config, dict):
            try:
                hasher.update(json.dumps(config, sort_keys=True).encode("utf-8"))
            except (TypeError, ValueError):
                pass
    hasher.update(bytes([ignore_pragma]))
    hasher.update(f"py{sys.version_info[0]}.{sys.version_info[1]}:".encode("ascii"))
    hasher.update(b"builtin_rules_cache_v20")
    return hasher.hexdigest()


def finding_to_dict(finding: Any) -> dict[str, Any]:
    """Convert an ASTFinding or finding-like object/dict to a JSON-serializable dict."""
    if isinstance(finding, dict):
        return finding
    return {
        "rule_id": getattr(finding, "rule_id", ""),
        "filename": getattr(finding, "filename", ""),
        "lineno": getattr(finding, "lineno", 0),
        "col_offset": getattr(finding, "col_offset", None),
        "function_name": getattr(finding, "function_name", ""),
        "message": getattr(finding, "message", ""),
        "suggested_fix_hint": getattr(finding, "suggested_fix_hint", ""),
        "confidence": getattr(finding, "confidence", "HIGH"),
        "evidence": [asdict(step) for step in getattr(finding, "evidence", [])],
        "cwe": getattr(finding, "cwe", None),
        "end_lineno": getattr(finding, "end_lineno", None),
    }


def dict_to_finding(data: dict[str, Any]) -> ASTFinding:
    """Reconstruct an ASTFinding object from a cached dictionary."""
    from concurrency_guard.scanner.ast_rules import ASTFinding, EvidenceStep

    if not isinstance(data, dict) or not isinstance(data.get("rule_id"), str):
        raise TypeError("Invalid cached finding")
    for attr in ("filename", "function_name", "message", "suggested_fix_hint", "confidence"):
        if attr in data and not isinstance(data[attr], str):
            raise ValueError(f"Invalid cached {attr}")
    for attr in ("lineno", "end_lineno", "col_offset"):
        if data.get(attr) is not None and type(data[attr]) is not int:
            raise ValueError(f"Invalid cached {attr}")
    if data.get("cwe") is not None and not isinstance(data["cwe"], str):
        raise ValueError("Invalid cached CWE")
    if data.get("lineno", 0) is None or data.get("lineno", 0) < 0 or (data.get("col_offset") or 0) < 0:
        raise ValueError("Invalid cached location")
    if data.get("end_lineno") is not None and data["end_lineno"] < data.get("lineno", 0):
        raise ValueError("Invalid cached end line")
    evidence = data.get("evidence", [])
    if not isinstance(evidence, list) or any(
        not isinstance(step, dict) or not isinstance(step.get("file"), str)
        or not isinstance(step.get("message"), str) or type(step.get("line")) is not int
        or type(step.get("column")) is not int or step["line"] < 1 or step["column"] < 0 for step in evidence
    ):
        raise ValueError("Invalid cached evidence")

    return ASTFinding(
        rule_id=str(data.get("rule_id", "")),
        filename=str(data.get("filename", "")),
        lineno=int(data.get("lineno", 0)),
        function_name=str(data.get("function_name", "")),
        message=str(data.get("message", "")),
        suggested_fix_hint=str(data.get("suggested_fix_hint", "")),
        confidence=str(data.get("confidence", "HIGH")),
        end_lineno=data.get("end_lineno"),
        evidence=[EvidenceStep(**step) for step in data.get("evidence", [])],
        cwe=data.get("cwe"),
        col_offset=data.get("col_offset"),
    )


class CacheManager:
    """Thread-safe, SQLite-backed cache manager for AST scan findings."""

    def __init__(
        self,
        cache_db_path: Union[Path, str],
        scanner_version: str,
        rules_hash: str,
    ) -> None:
        self.cache_db_path = Path(cache_db_path)
        self.scanner_version = scanner_version
        self.rules_hash = rules_hash
        self._lock = threading.RLock()
        self._init_db()

    def _normalize_path(self, filepath: Path) -> str:
        """Return a normalized string path for cache lookup."""
        try:
            return str(filepath.resolve())
        except (OSError, RuntimeError):
            return str(filepath)

    @contextmanager
    def _get_connection(self) -> Iterator[sqlite3.Connection]:
        """Provide a thread-safe connection with proper timeout and cleanup."""
        if self.cache_db_path.parent != Path("."):
            self.cache_db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(
            str(self.cache_db_path),
            check_same_thread=False,
            timeout=30.0,
        )
        try:
            yield conn
        finally:
            conn.close()

    def _init_db(self, force: bool = False) -> None:
        """Initialize the SQLite database and create file_cache table."""
        with self._lock:
            try:
                with self._get_connection() as conn:
                    conn.execute("PRAGMA journal_mode=WAL;")
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS file_cache (
                            filepath TEXT PRIMARY KEY,
                            content_hash TEXT NOT NULL,
                            scan_results_json TEXT NOT NULL,
                            timestamp REAL NOT NULL
                        );
                        """
                    )
                    conn.commit()
            except (sqlite3.Error, OSError) as exc:
                if not force and self._is_corruption(exc):
                    logger.warning(
                        "Cache database at '%s' is corrupted or unreadable (%s).",
                        self.cache_db_path,
                        exc,
                    )
                    self._recreate_db()

    @staticmethod
    def _is_corruption(exc: BaseException) -> bool:
        code = getattr(exc, "sqlite_errorcode", None)
        if isinstance(code, int):
            return code & 0xff in {11, 26}  # SQLITE_CORRUPT, SQLITE_NOTADB
        return isinstance(exc, sqlite3.DatabaseError) and any(
            reason in str(exc).lower() for reason in ("malformed", "not a database")
        )

    def _recreate_db(self) -> None:
        """Delete corrupted database files and reinitialize a clean cache."""
        with self._lock:
            for ext in ("", "-wal", "-shm", "-journal"):
                target = Path(f"{self.cache_db_path}{ext}")
                try:
                    if target.exists():
                        target.unlink()
                except OSError:
                    pass
            try:
                self._init_db(force=True)
            except (sqlite3.Error, OSError) as exc:
                logger.warning("Failed to recreate cache database at '%s': %s", self.cache_db_path, exc)

    def compute_content_hash(
        self,
        file_bytes: bytes,
        dependency_digest: Optional[str] = None,
    ) -> str:
        """Compute the content hash using current scanner version, rules hash, and dependency digest."""
        return compute_cache_key(
            file_bytes,
            self.scanner_version,
            self.rules_hash,
            dependency_digest=dependency_digest,
        )

    def get_cached_findings(
        self,
        filepath: Path,
        dependency_digest: Optional[str] = None,
    ) -> Optional[list[dict[str, Any]]]:
        """Retrieve cached findings for filepath if content and parameters match."""
        with self._lock:
            try:
                file_bytes = filepath.read_bytes()
            except OSError:
                return None

            content_hash = self.compute_content_hash(file_bytes, dependency_digest=dependency_digest)
            norm_path = self._normalize_path(filepath)

            try:
                with self._get_connection() as conn:
                    cursor = conn.cursor()
                    cursor.execute(
                        "SELECT content_hash, scan_results_json FROM file_cache WHERE filepath = ?",
                        (norm_path,),
                    )
                    row = cursor.fetchone()
                    if row is None and norm_path != str(filepath):
                        cursor.execute(
                            "SELECT content_hash, scan_results_json FROM file_cache WHERE filepath = ?",
                            (str(filepath),),
                        )
                        row = cursor.fetchone()

                    if row is not None:
                        cached_hash, results_json = row[0], row[1]
                        if cached_hash == content_hash:
                            try:
                                loaded = json.loads(results_json)
                                if not isinstance(loaded, list):
                                    return None
                                for item in loaded:
                                    dict_to_finding(item)
                                return loaded
                            except (ValueError, TypeError, RecursionError, OverflowError):
                                return None
                        return None
            except (sqlite3.Error, OSError, json.JSONDecodeError) as exc:
                logger.warning(
                    "Cache read failed on '%s' (%s).",
                    self.cache_db_path,
                    exc,
                )
                if self._is_corruption(exc):
                    self._recreate_db()
                return None
            return None

    def update_cache(
        self,
        filepath: Path,
        findings: list[dict[str, Any]],
        dependency_digest: Optional[str] = None,
    ) -> None:
        """Store or update the scan findings for filepath in the SQLite cache."""
        with self._lock:
            try:
                file_bytes = filepath.read_bytes()
            except OSError:
                return

            content_hash = self.compute_content_hash(file_bytes, dependency_digest=dependency_digest)
            norm_path = self._normalize_path(filepath)
            try:
                scan_results_json = json.dumps(findings)
            except (TypeError, ValueError, OverflowError) as exc:
                logger.warning("Cache serialization failed for '%s': %s", filepath, exc)
                return
            now = time.time()

            for attempt in range(2):
                try:
                    with self._get_connection() as conn:
                        conn.execute(
                            """
                            INSERT OR REPLACE INTO file_cache (filepath, content_hash, scan_results_json, timestamp)
                            VALUES (?, ?, ?, ?);
                            """,
                            (norm_path, content_hash, scan_results_json, now),
                        )
                        conn.commit()
                    break
                except (sqlite3.Error, OSError) as exc:
                    logger.warning(
                        "Cache write failed on '%s' (%s).",
                        self.cache_db_path,
                        exc,
                    )
                    if not self._is_corruption(exc):
                        return
                    self._recreate_db()
                    if attempt == 1:
                        break

    def purge_stale_entries(self, existing_filepaths: set[Path]) -> None:
        """Purge cache entries for files that no longer exist or are not in existing_filepaths."""
        with self._lock:
            valid_paths = {self._normalize_path(p) for p in existing_filepaths} | {str(p) for p in existing_filepaths}
            try:
                with self._get_connection() as conn:
                    cursor = conn.cursor()
                    cursor.execute("SELECT filepath FROM file_cache")
                    rows = cursor.fetchall()
                    stale_paths: list[str] = []
                    for row in rows:
                        row_path = row[0]
                        if row_path not in valid_paths:
                            stale_paths.append(row_path)
                            continue
                        try:
                            exists = Path(row_path).exists()
                        except OSError:
                            exists = False
                        if not exists:
                            stale_paths.append(row_path)
                    if stale_paths:
                        cursor.executemany("DELETE FROM file_cache WHERE filepath = ?", [(p,) for p in stale_paths])
                        conn.commit()
            except (sqlite3.Error, OSError) as exc:
                logger.warning("Cache purge failed on '%s': %s", self.cache_db_path, exc)
                if self._is_corruption(exc):
                    self._recreate_db()

    def clear_cache(self) -> None:
        """Clear all cached entries from the database."""
        with self._lock:
            try:
                with self._get_connection() as conn:
                    conn.execute("DELETE FROM file_cache")
                    conn.commit()
            except (sqlite3.Error, OSError) as exc:
                logger.warning("Cache clear failed on '%s': %s", self.cache_db_path, exc)
                if self._is_corruption(exc):
                    self._recreate_db()

    def get_entry_count(self) -> int:
        """Return total number of entries currently stored in file_cache."""
        with self._lock:
            try:
                with self._get_connection() as conn:
                    row = conn.execute("SELECT COUNT(*) FROM file_cache").fetchone()
                    return int(row[0]) if row else 0
            except (sqlite3.Error, OSError):
                return 0
