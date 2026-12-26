"""Durable replay-protection nonce store and execution receipt ledger for Qadar.

Provides a zero-dependency standard-library storage abstraction (:class:`NonceStore`)
with two thread-safe implementations:

- :class:`InMemoryNonceStore`: fast in-memory store protected by a :class:`threading.Lock`.
- :class:`SQLiteNonceStore`: crash-durable SQLite store configured with WAL journaling,
  ``synchronous=FULL``, ``busy_timeout=5000``, and atomic
  ``INSERT ... ON CONFLICT(issuer, nonce) DO NOTHING`` replay protection inside
  ``BEGIN IMMEDIATE`` write transactions.
"""

from __future__ import annotations

import contextlib
import json
import sqlite3
import threading
import time
from collections.abc import Iterator, Sequence
from pathlib import Path
from types import TracebackType
from typing import Any, Protocol, runtime_checkable

_SCHEMA_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS consumed_nonces (
        issuer TEXT NOT NULL,
        nonce TEXT NOT NULL,
        exp_epoch INTEGER NOT NULL,
        recorded_at INTEGER NOT NULL,
        PRIMARY KEY (issuer, nonce)
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_consumed_nonces_exp_epoch
        ON consumed_nonces (exp_epoch)
    """,
    """
    CREATE TABLE IF NOT EXISTS execution_receipts (
        receipt_id TEXT PRIMARY KEY,
        executed_at INTEGER NOT NULL,
        receipt_json TEXT NOT NULL
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_execution_receipts_executed_at
        ON execution_receipts (executed_at)
    """,
)


def _deserialize_receipt(raw_json: str) -> dict[str, Any]:
    """Decode a stored receipt JSON object and verify its top-level type."""
    parsed = json.loads(raw_json)
    if not isinstance(parsed, dict):
        raise ValueError("Stored execution receipt must be a JSON object")
    return parsed


@runtime_checkable
class NonceStore(Protocol):
    """Protocol for replay-protection nonce tracking and execution receipt persistence."""

    def contains(self, issuer: str, nonce: str, now_epoch: int) -> bool:
        """Return ``True`` if ``(issuer, nonce)`` is recorded and unexpired at ``now_epoch``."""
        ...

    def record(
        self,
        issuer: str,
        nonce: str,
        exp_epoch: int,
        now_epoch: int | None = None,
    ) -> bool:
        """Atomically record ``(issuer, nonce)``.

        Returns ``True`` if newly recorded (first use admitted) or ``False`` if the
        ``(issuer, nonce)`` pair was already consumed (replay rejected).
        """
        ...

    def record_batch(
        self,
        entries: Sequence[tuple[str, str, int]],
        now_epoch: int | None = None,
    ) -> tuple[bool, tuple[str, str] | None]:
        """Atomically record a batch of ``(issuer, nonce, exp_epoch)`` tuples.

        Commits all entries or rolls back the entire batch on the first conflict
        so multi-attestation bundles never partially consume nonces.
        Returns ``(True, None)`` on success, or ``(False, (issuer, nonce))`` on
        replay conflict.
        """
        ...

    def all_active(self, now_epoch: int) -> list[tuple[str, str]]:
        """Return deterministically sorted active ``(issuer, nonce)`` pairs (``exp > now_epoch``)."""
        ...

    def prune(self, now_epoch: int) -> int:
        """Delete expired nonces (``exp <= now_epoch``) and return the number deleted."""
        ...

    def store_receipt(
        self,
        receipt_id: str,
        receipt: dict[str, Any],
        executed_at: int,
    ) -> None:
        """Persist an execution receipt keyed by ``receipt_id``."""
        ...

    def get_receipt(self, receipt_id: str) -> dict[str, Any] | None:
        """Retrieve a stored execution receipt by ``receipt_id``, or ``None`` if absent."""
        ...

    def list_receipts(self, limit: int = 100) -> list[dict[str, Any]]:
        """Return up to ``limit`` stored execution receipts ordered newest-first."""
        ...


class InMemoryNonceStore:
    """Thread-safe in-memory :class:`NonceStore` implementation."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._nonces: dict[tuple[str, str], tuple[int, int]] = {}
        self._receipts: dict[str, tuple[int, str]] = {}

    def __enter__(self) -> InMemoryNonceStore:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.close()

    def close(self) -> None:
        """No-op close for interface symmetry with :class:`SQLiteNonceStore`."""

    def contains(self, issuer: str, nonce: str, now_epoch: int) -> bool:
        now = int(now_epoch)
        with self._lock:
            entry = self._nonces.get((issuer, nonce))
            if entry is None:
                return False
            exp_epoch, _recorded_at = entry
            return exp_epoch > now

    def record(
        self,
        issuer: str,
        nonce: str,
        exp_epoch: int,
        now_epoch: int | None = None,
    ) -> bool:
        recorded_at = int(time.time()) if now_epoch is None else int(now_epoch)
        key = (issuer, nonce)
        with self._lock:
            if key in self._nonces:
                return False
            self._nonces[key] = (int(exp_epoch), recorded_at)
            return True

    def record_batch(
        self,
        entries: Sequence[tuple[str, str, int]],
        now_epoch: int | None = None,
    ) -> tuple[bool, tuple[str, str] | None]:
        if not entries:
            return True, None
        recorded_at = int(time.time()) if now_epoch is None else int(now_epoch)
        if type(self).record is not InMemoryNonceStore.record:
            # Preserve custom subclass overrides of `record()` while rolling back
            # any already-inserted keys on conflict.
            inserted: list[tuple[str, str]] = []
            for issuer, nonce, exp_epoch in entries:
                if not self.record(issuer, nonce, exp_epoch, now_epoch=recorded_at):
                    with self._lock:
                        for prev_key in inserted:
                            self._nonces.pop(prev_key, None)
                    return False, (issuer, nonce)
                inserted.append((issuer, nonce))
            return True, None
        seen_in_batch: set[tuple[str, str]] = set()
        with self._lock:
            for issuer, nonce, _exp_epoch in entries:
                key = (issuer, nonce)
                if key in self._nonces or key in seen_in_batch:
                    return False, key
                seen_in_batch.add(key)
            for issuer, nonce, exp_epoch in entries:
                self._nonces[(issuer, nonce)] = (int(exp_epoch), recorded_at)
            return True, None

    def all_active(self, now_epoch: int) -> list[tuple[str, str]]:
        now = int(now_epoch)
        with self._lock:
            return sorted(
                key for key, (exp_epoch, _recorded_at) in self._nonces.items() if exp_epoch > now
            )

    def prune(self, now_epoch: int) -> int:
        now = int(now_epoch)
        with self._lock:
            expired_keys = [
                key for key, (exp_epoch, _recorded_at) in self._nonces.items() if exp_epoch <= now
            ]
            for key in expired_keys:
                del self._nonces[key]
            return len(expired_keys)

    def store_receipt(
        self,
        receipt_id: str,
        receipt: dict[str, Any],
        executed_at: int,
    ) -> None:
        serialized = json.dumps(receipt, sort_keys=True)
        with self._lock:
            self._receipts[receipt_id] = (int(executed_at), serialized)

    def get_receipt(self, receipt_id: str) -> dict[str, Any] | None:
        with self._lock:
            entry = self._receipts.get(receipt_id)
        if entry is None:
            return None
        _executed_at, raw_json = entry
        return _deserialize_receipt(raw_json)

    def list_receipts(self, limit: int = 100) -> list[dict[str, Any]]:
        if limit <= 0:
            return []
        with self._lock:
            ordered = sorted(
                self._receipts.items(),
                key=lambda item: (-item[1][0], item[0]),
            )
            raw_items = [raw_json for _rid, (_ts, raw_json) in ordered[:limit]]
        return [_deserialize_receipt(raw_json) for raw_json in raw_items]


class SQLiteNonceStore:
    """Thread-safe, restart-durable SQLite :class:`NonceStore` implementation.

    Configures SQLite with ``PRAGMA journal_mode=WAL``, ``PRAGMA synchronous=FULL``,
    and ``PRAGMA busy_timeout=5000``. Write operations run inside explicit
    ``BEGIN IMMEDIATE`` transactions so concurrent threads and processes serialize
    cleanly without lock-upgrade deadlocks, and replay checks execute atomically
    via ``INSERT ... ON CONFLICT(issuer, nonce) DO NOTHING`` on
    ``PRIMARY KEY (issuer, nonce)``.
    """

    def __init__(self, db_path: str | Path) -> None:
        raw_path = str(db_path)
        if raw_path != ":memory:" and not raw_path.startswith("file:"):
            resolved = Path(db_path)
            resolved.parent.mkdir(parents=True, exist_ok=True)
            self._db_path = str(resolved)
        else:
            self._db_path = raw_path

        self._lock = threading.Lock()
        self._closed = False
        self._conn = sqlite3.connect(
            self._db_path,
            timeout=5.0,
            isolation_level=None,
            check_same_thread=False,
        )
        try:
            self._initialize()
        except BaseException:
            self._conn.close()
            self._closed = True
            raise

    @property
    def db_path(self) -> str:
        """Filesystem path (or SQLite URI / ``:memory:``) backing this store."""
        return self._db_path

    def __enter__(self) -> SQLiteNonceStore:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.close()

    def close(self) -> None:
        """Close the underlying SQLite connection (idempotent)."""
        with self._lock:
            if not self._closed:
                self._conn.close()
                self._closed = True

    def _ensure_open(self) -> None:
        if self._closed:
            raise RuntimeError("SQLiteNonceStore is closed")

    def _initialize(self) -> None:
        with self._lock, contextlib.closing(self._conn.cursor()) as cur:
            # Set busy_timeout first so concurrent initializers wait cleanly
            # rather than failing immediately while switching journal mode.
            cur.execute("PRAGMA busy_timeout = 5000;")
            cur.execute("PRAGMA journal_mode = WAL;")
            cur.execute("PRAGMA synchronous = FULL;")

        with self._write_tx() as cur:
            for statement in _SCHEMA_STATEMENTS:
                cur.execute(statement)

    @contextlib.contextmanager
    def _write_tx(self) -> Iterator[sqlite3.Cursor]:
        """Acquire the store lock and run a ``BEGIN IMMEDIATE`` transaction."""
        with self._lock:
            self._ensure_open()
            with contextlib.closing(self._conn.cursor()) as cur:
                cur.execute("BEGIN IMMEDIATE")
                try:
                    yield cur
                except BaseException:
                    if self._conn.in_transaction:
                        cur.execute("ROLLBACK")
                    raise
                else:
                    cur.execute("COMMIT")

    def contains(self, issuer: str, nonce: str, now_epoch: int) -> bool:
        now = int(now_epoch)
        with self._lock:
            self._ensure_open()
            with contextlib.closing(self._conn.cursor()) as cur:
                cur.execute(
                    """
                    SELECT 1
                    FROM consumed_nonces
                    WHERE issuer = ? AND nonce = ? AND exp_epoch > ?
                    LIMIT 1
                    """,
                    (issuer, nonce, now),
                )
                return cur.fetchone() is not None

    def record(
        self,
        issuer: str,
        nonce: str,
        exp_epoch: int,
        now_epoch: int | None = None,
    ) -> bool:
        recorded_at = int(time.time()) if now_epoch is None else int(now_epoch)
        with self._write_tx() as cur:
            cur.execute(
                """
                INSERT INTO consumed_nonces
                    (issuer, nonce, exp_epoch, recorded_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(issuer, nonce) DO NOTHING
                """,
                (issuer, nonce, int(exp_epoch), recorded_at),
            )
            return cur.rowcount == 1

    def record_batch(
        self,
        entries: Sequence[tuple[str, str, int]],
        now_epoch: int | None = None,
    ) -> tuple[bool, tuple[str, str] | None]:
        if not entries:
            return True, None
        recorded_at = int(time.time()) if now_epoch is None else int(now_epoch)
        with self._lock:
            self._ensure_open()
            with contextlib.closing(self._conn.cursor()) as cur:
                cur.execute("BEGIN IMMEDIATE")
                try:
                    for issuer, nonce, exp_epoch in entries:
                        cur.execute(
                            """
                            INSERT INTO consumed_nonces
                                (issuer, nonce, exp_epoch, recorded_at)
                            VALUES (?, ?, ?, ?)
                            ON CONFLICT(issuer, nonce) DO NOTHING
                            """,
                            (issuer, nonce, int(exp_epoch), recorded_at),
                        )
                        if cur.rowcount != 1:
                            cur.execute("ROLLBACK")
                            return False, (issuer, nonce)
                    cur.execute("COMMIT")
                    return True, None
                except BaseException:
                    if self._conn.in_transaction:
                        cur.execute("ROLLBACK")
                    raise

    def all_active(self, now_epoch: int) -> list[tuple[str, str]]:
        now = int(now_epoch)
        with self._lock:
            self._ensure_open()
            with contextlib.closing(self._conn.cursor()) as cur:
                cur.execute(
                    """
                    SELECT issuer, nonce
                    FROM consumed_nonces
                    WHERE exp_epoch > ?
                    ORDER BY issuer ASC, nonce ASC
                    """,
                    (now,),
                )
                return [(str(row[0]), str(row[1])) for row in cur.fetchall()]

    def prune(self, now_epoch: int) -> int:
        now = int(now_epoch)
        with self._write_tx() as cur:
            cur.execute(
                "DELETE FROM consumed_nonces WHERE exp_epoch <= ?",
                (now,),
            )
            return int(cur.rowcount)

    def store_receipt(
        self,
        receipt_id: str,
        receipt: dict[str, Any],
        executed_at: int,
    ) -> None:
        serialized = json.dumps(receipt, sort_keys=True)
        with self._write_tx() as cur:
            cur.execute(
                """
                INSERT OR REPLACE INTO execution_receipts
                    (receipt_id, executed_at, receipt_json)
                VALUES (?, ?, ?)
                """,
                (receipt_id, int(executed_at), serialized),
            )

    def get_receipt(self, receipt_id: str) -> dict[str, Any] | None:
        with self._lock:
            self._ensure_open()
            with contextlib.closing(self._conn.cursor()) as cur:
                cur.execute(
                    """
                    SELECT receipt_json
                    FROM execution_receipts
                    WHERE receipt_id = ?
                    """,
                    (receipt_id,),
                )
                row = cur.fetchone()
        if row is None:
            return None
        return _deserialize_receipt(str(row[0]))

    def list_receipts(self, limit: int = 100) -> list[dict[str, Any]]:
        if limit <= 0:
            return []
        with self._lock:
            self._ensure_open()
            with contextlib.closing(self._conn.cursor()) as cur:
                cur.execute(
                    """
                    SELECT receipt_json
                    FROM execution_receipts
                    ORDER BY executed_at DESC, receipt_id ASC
                    LIMIT ?
                    """,
                    (int(limit),),
                )
                rows = cur.fetchall()
        return [_deserialize_receipt(str(row[0])) for row in rows]
