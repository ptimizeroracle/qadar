"""Durable replay-protection nonce store and execution receipt ledger for Qadar.

Provides a zero-dependency standard-library storage abstraction (:class:`NonceStore`)
with these thread-safe implementations:

- :class:`InMemoryNonceStore`: fast in-memory store protected by a :class:`threading.Lock`.
- :class:`SQLiteNonceStore`: crash-durable SQLite store configured with WAL journaling,
  ``synchronous=FULL``, ``busy_timeout=5000``, and atomic
  ``INSERT ... ON CONFLICT(issuer, nonce) DO NOTHING`` replay protection inside
  ``BEGIN IMMEDIATE`` write transactions.
- :class:`PostgresNonceStore`: shared high-availability store over an injected
  DBAPI-2.0 connection (``psycopg``-compatible, paramstyle ``%s``).
- :class:`RedisNonceStore`: shared high-availability store over an injected
  Redis-compatible client (``SET NX EX`` and an atomic Lua batch claim).

The HA adapters import no database driver: the caller injects the connection or
client, so ``import qadar`` works without ``psycopg`` or ``redis`` installed.
"""

from __future__ import annotations

import contextlib
import json
import re
import sqlite3
import threading
import time
from collections.abc import Callable, Iterator, Sequence
from pathlib import Path
from types import TracebackType
from typing import Any, Protocol, TypeVar, runtime_checkable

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


# ---------------------------------------------------------------------------
# High-availability adapters (injected drivers, no driver import)
# ---------------------------------------------------------------------------

_T = TypeVar("_T")

SQL_IDENTIFIER_PATTERN = r"^[A-Za-z_][A-Za-z0-9_]{0,62}$"
_SQL_IDENTIFIER_RE = re.compile(SQL_IDENTIFIER_PATTERN)
_REDIS_KEY_PREFIX_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.\-]{0,63}$")

LUA_CLAIM_BATCH = """
-- Atomic all-or-nothing claim of replay-protection nonce keys.
-- KEYS[i] is a nonce key and ARGV[i] its positive TTL in seconds.
-- Every key is checked before any key is written. Returns 0 when every key
-- was claimed, or the 1-based index of the first key that already exists
-- (then no key of the batch is written).
for i = 1, #KEYS do
  if redis.call('EXISTS', KEYS[i]) == 1 then
    return i
  end
end
for i = 1, #KEYS do
  redis.call('SET', KEYS[i], '1', 'NX', 'EX', ARGV[i])
end
return 0
"""


def _effective_now(now_epoch: int | None) -> int:
    return int(time.time()) if now_epoch is None else int(now_epoch)


def _is_claimable(issuer: str, nonce: str, exp_epoch: int, now_epoch: int) -> bool:
    """Return ``True`` when a claim is valid: non-empty pair and ``exp_epoch > now_epoch``."""
    return bool(issuer) and bool(nonce) and exp_epoch > now_epoch


def _prepare_batch(
    entries: Sequence[tuple[str, str, int]],
    now_epoch: int,
) -> tuple[list[tuple[str, str, int]], tuple[str, str] | None]:
    """Normalize a batch and find the first invalid or in-batch duplicate pair.

    Returns ``(normalized, None)`` when every entry is claimable and unique, or
    ``([], (issuer, nonce))`` for the first entry that must deny the batch.
    """
    normalized: list[tuple[str, str, int]] = []
    seen: set[tuple[str, str]] = set()
    for raw_issuer, raw_nonce, raw_exp in entries:
        key = (str(raw_issuer), str(raw_nonce))
        exp_epoch = int(raw_exp)
        if key in seen or not _is_claimable(key[0], key[1], exp_epoch, now_epoch):
            return [], key
        seen.add(key)
        normalized.append((key[0], key[1], exp_epoch))
    return normalized, None


def _as_text(value: object) -> str:
    """Decode a driver reply (``bytes``, ``memoryview`` or ``str``) to ``str``."""
    if isinstance(value, memoryview):
        value = value.tobytes()
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8")
    return str(value)


def _validate_sql_identifier(name: object, what: str) -> str:
    """Return ``name`` if it is a safe SQL identifier, else raise :class:`ValueError`."""
    if not isinstance(name, str) or _SQL_IDENTIFIER_RE.fullmatch(name) is None:
        raise ValueError(
            f"invalid SQL identifier for {what}: {name!r} (must match {SQL_IDENTIFIER_PATTERN})"
        )
    return name


class PostgresNonceStore:
    """Shared PostgreSQL :class:`NonceStore` over an injected DBAPI-2.0 connection.

    ``connection`` is a DBAPI-2.0 connection with paramstyle ``%s`` (for example
    a ``psycopg`` connection) or a zero-argument factory that returns one. This
    module never imports a driver. A connection built by a factory is owned and
    closed by :meth:`close`; an injected connection stays owned by the caller.

    Every claim runs in one explicit transaction: ``DELETE`` the expired row of
    the pair, ``INSERT ... ON CONFLICT (issuer, nonce) DO NOTHING``, then
    ``COMMIT``. A conflict or an in-batch duplicate rolls the whole transaction
    back, so a multi-attestation batch never partially consumes nonces. A driver
    error rolls back and is raised again. Use of the connection is serialised
    with a :class:`threading.Lock`; for parallel claims across pods, give each
    pod its own store and connection.

    Only validated identifiers (``^[A-Za-z_][A-Za-z0-9_]{0,62}$``) enter the SQL
    text; every value is passed as a ``%s`` parameter. The SQL is portable: it
    also runs on SQLite 3.24+ after a ``%s`` to ``?`` translation.
    """

    def __init__(
        self,
        connection: Any | Callable[[], Any],
        *,
        table_prefix: str = "qadar",
        init_schema: bool = False,
    ) -> None:
        prefix = _validate_sql_identifier(table_prefix, "table_prefix")
        self._table_prefix = prefix
        self._nonces_table = _validate_sql_identifier(f"{prefix}_nonces", "nonce table")
        self._receipts_table = _validate_sql_identifier(f"{prefix}_receipts", "receipt table")
        self._nonces_index = _validate_sql_identifier(
            f"{prefix}_nonces_exp_epoch_idx", "nonce expiry index"
        )
        self._receipts_index = _validate_sql_identifier(
            f"{prefix}_receipts_executed_at_idx", "receipt time index"
        )

        if hasattr(connection, "cursor"):
            self._conn: Any = connection
            self._owns_connection = False
        elif callable(connection):
            self._conn = connection()
            self._owns_connection = True
            if not hasattr(self._conn, "cursor"):
                raise TypeError("connection factory must return a DBAPI-2.0 connection")
        else:
            raise TypeError("connection must be a DBAPI-2.0 connection or a zero-argument factory")

        self._lock = threading.Lock()
        self._closed = False

        nonces = self._nonces_table
        receipts = self._receipts_table
        self._schema_statements: tuple[str, ...] = (
            f"""
            CREATE TABLE IF NOT EXISTS {nonces} (
                issuer TEXT NOT NULL,
                nonce TEXT NOT NULL,
                exp_epoch BIGINT NOT NULL,
                recorded_at BIGINT NOT NULL,
                PRIMARY KEY (issuer, nonce)
            )
            """,
            f"CREATE INDEX IF NOT EXISTS {self._nonces_index} ON {nonces} (exp_epoch)",
            f"""
            CREATE TABLE IF NOT EXISTS {receipts} (
                receipt_id TEXT PRIMARY KEY,
                executed_at BIGINT NOT NULL,
                receipt_json TEXT NOT NULL
            )
            """,
            f"CREATE INDEX IF NOT EXISTS {self._receipts_index} ON {receipts} (executed_at)",
        )
        self._sql_delete_expired = (
            f"DELETE FROM {nonces} WHERE issuer = %s AND nonce = %s AND exp_epoch <= %s"
        )
        self._sql_insert = (
            f"INSERT INTO {nonces} (issuer, nonce, exp_epoch, recorded_at) "
            "VALUES (%s, %s, %s, %s) ON CONFLICT (issuer, nonce) DO NOTHING"
        )
        self._sql_contains = (
            f"SELECT 1 FROM {nonces} WHERE issuer = %s AND nonce = %s AND exp_epoch > %s LIMIT 1"
        )
        self._sql_all_active = (
            f"SELECT issuer, nonce FROM {nonces} WHERE exp_epoch > %s "
            "ORDER BY issuer ASC, nonce ASC"
        )
        self._sql_prune = f"DELETE FROM {nonces} WHERE exp_epoch <= %s"
        self._sql_upsert_receipt = (
            f"INSERT INTO {receipts} (receipt_id, executed_at, receipt_json) "
            "VALUES (%s, %s, %s) ON CONFLICT (receipt_id) DO UPDATE SET "
            "executed_at = EXCLUDED.executed_at, receipt_json = EXCLUDED.receipt_json"
        )
        self._sql_get_receipt = f"SELECT receipt_json FROM {receipts} WHERE receipt_id = %s"
        self._sql_list_receipts = (
            f"SELECT receipt_json FROM {receipts} "
            "ORDER BY executed_at DESC, receipt_id ASC LIMIT %s"
        )

        if init_schema:
            try:
                self.init_schema()
            except BaseException:
                self.close()
                raise

    @property
    def table_prefix(self) -> str:
        """Validated table prefix."""
        return self._table_prefix

    @property
    def nonces_table(self) -> str:
        """Name of the consumed-nonce table (``<prefix>_nonces``)."""
        return self._nonces_table

    @property
    def receipts_table(self) -> str:
        """Name of the execution receipt table (``<prefix>_receipts``)."""
        return self._receipts_table

    def __enter__(self) -> PostgresNonceStore:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.close()

    def close(self) -> None:
        """Close the store (idempotent); closes the connection only if a factory built it."""
        with self._lock:
            if self._closed:
                return
            self._closed = True
            if self._owns_connection:
                self._conn.close()

    def _ensure_open(self) -> None:
        if self._closed:
            raise RuntimeError("PostgresNonceStore is closed")

    def _run(self, work: Callable[[Any], tuple[bool, _T]]) -> _T:
        """Run ``work(cursor)`` in one transaction under the connection lock.

        ``work`` returns ``(commit, result)``: the transaction is committed when
        ``commit`` is true and rolled back otherwise. Any exception rolls back
        and is raised again.
        """
        with self._lock:
            self._ensure_open()
            cur = self._conn.cursor()
            try:
                commit, result = work(cur)
                if commit:
                    self._conn.commit()
                else:
                    self._conn.rollback()
                return result
            except BaseException:
                with contextlib.suppress(Exception):
                    self._conn.rollback()
                raise
            finally:
                with contextlib.suppress(Exception):
                    cur.close()

    def init_schema(self) -> None:
        """Create the nonce and receipt tables and their indexes (idempotent)."""

        def work(cur: Any) -> tuple[bool, None]:
            for statement in self._schema_statements:
                cur.execute(statement)
            return True, None

        self._run(work)

    def _claim_one(self, cur: Any, issuer: str, nonce: str, exp_epoch: int, now: int) -> bool:
        cur.execute(self._sql_delete_expired, (issuer, nonce, now))
        cur.execute(self._sql_insert, (issuer, nonce, exp_epoch, now))
        return int(cur.rowcount) == 1

    def contains(self, issuer: str, nonce: str, now_epoch: int) -> bool:
        now = int(now_epoch)

        def work(cur: Any) -> tuple[bool, bool]:
            cur.execute(self._sql_contains, (str(issuer), str(nonce), now))
            return True, cur.fetchone() is not None

        return self._run(work)

    def record(
        self,
        issuer: str,
        nonce: str,
        exp_epoch: int,
        now_epoch: int | None = None,
    ) -> bool:
        self._ensure_open()
        now = _effective_now(now_epoch)
        issuer_s, nonce_s, exp = str(issuer), str(nonce), int(exp_epoch)
        if not _is_claimable(issuer_s, nonce_s, exp, now):
            return False

        def work(cur: Any) -> tuple[bool, bool]:
            inserted = self._claim_one(cur, issuer_s, nonce_s, exp, now)
            return inserted, inserted

        return self._run(work)

    def record_batch(
        self,
        entries: Sequence[tuple[str, str, int]],
        now_epoch: int | None = None,
    ) -> tuple[bool, tuple[str, str] | None]:
        self._ensure_open()
        if not entries:
            return True, None
        now = _effective_now(now_epoch)
        normalized, rejected = _prepare_batch(entries, now)
        if rejected is not None:
            return False, rejected

        def work(cur: Any) -> tuple[bool, tuple[bool, tuple[str, str] | None]]:
            for issuer, nonce, exp in normalized:
                if not self._claim_one(cur, issuer, nonce, exp, now):
                    return False, (False, (issuer, nonce))
            return True, (True, None)

        return self._run(work)

    def all_active(self, now_epoch: int) -> list[tuple[str, str]]:
        now = int(now_epoch)

        def work(cur: Any) -> tuple[bool, list[tuple[str, str]]]:
            cur.execute(self._sql_all_active, (now,))
            rows = cur.fetchall()
            return True, sorted((_as_text(row[0]), _as_text(row[1])) for row in rows)

        return self._run(work)

    def prune(self, now_epoch: int) -> int:
        now = int(now_epoch)

        def work(cur: Any) -> tuple[bool, int]:
            cur.execute(self._sql_prune, (now,))
            return True, max(0, int(cur.rowcount))

        return self._run(work)

    def store_receipt(
        self,
        receipt_id: str,
        receipt: dict[str, Any],
        executed_at: int,
    ) -> None:
        serialized = json.dumps(receipt, sort_keys=True)
        params = (str(receipt_id), int(executed_at), serialized)

        def work(cur: Any) -> tuple[bool, None]:
            cur.execute(self._sql_upsert_receipt, params)
            return True, None

        self._run(work)

    def get_receipt(self, receipt_id: str) -> dict[str, Any] | None:
        def work(cur: Any) -> tuple[bool, str | None]:
            cur.execute(self._sql_get_receipt, (str(receipt_id),))
            row = cur.fetchone()
            return True, None if row is None else _as_text(row[0])

        raw_json = self._run(work)
        return None if raw_json is None else _deserialize_receipt(raw_json)

    def list_receipts(self, limit: int = 100) -> list[dict[str, Any]]:
        if limit <= 0:
            return []

        def work(cur: Any) -> tuple[bool, list[str]]:
            cur.execute(self._sql_list_receipts, (int(limit),))
            return True, [_as_text(row[0]) for row in cur.fetchall()]

        return [_deserialize_receipt(raw_json) for raw_json in self._run(work)]


class RedisNonceStore:
    """Shared Redis :class:`NonceStore` over an injected Redis-compatible client.

    ``client`` must provide ``set(name, value, nx=, ex=)``, ``eval``, ``exists``,
    ``scan_iter``, ``hset``, ``hget`` and ``hgetall`` (for example a
    ``redis.Redis`` client); replies may be ``bytes`` or ``str``. This module
    never imports ``redis``. The client stays owned by the caller.

    - :meth:`record` runs ``SET <key> 1 NX EX <ttl>`` with
      ``ttl = max(1, exp_epoch - now_epoch)``.
    - :meth:`record_batch` runs one ``EVAL`` of :data:`LUA_CLAIM_BATCH`, which
      checks every key before it sets any, so a batch is all-or-nothing.
      In-batch duplicates are rejected before Redis is called.
    - A claim with an empty pair or ``exp_epoch <= now_epoch`` writes nothing
      and does not succeed. A client exception is raised again.

    Expiry is enforced by the Redis server TTL, so :meth:`contains` and
    :meth:`all_active` report the keys that the server still holds and
    :meth:`prune` has nothing to delete. Keys are
    ``<prefix>:nonce:<hex(issuer)>:<hex(nonce)>`` (UTF-8 hex), an injective and
    decodable encoding. Receipts live in the hash ``<prefix>:receipts``.
    Redis Cluster deployments need all nonce keys of a batch in one hash slot.
    """

    def __init__(self, client: Any, *, key_prefix: str = "qadar") -> None:
        if not isinstance(key_prefix, str) or _REDIS_KEY_PREFIX_RE.fullmatch(key_prefix) is None:
            raise ValueError(
                f"invalid key_prefix {key_prefix!r} (must match {_REDIS_KEY_PREFIX_RE.pattern})"
            )
        if client is None:
            raise TypeError("client must be a Redis-compatible client")
        self._client: Any = client
        self._key_prefix = key_prefix
        self._nonce_key_prefix = f"{key_prefix}:nonce:"
        self._receipts_key = f"{key_prefix}:receipts"
        self._closed = False

    @property
    def key_prefix(self) -> str:
        """Validated key prefix."""
        return self._key_prefix

    def __enter__(self) -> RedisNonceStore:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.close()

    def close(self) -> None:
        """Mark the store closed (idempotent); the injected client is not closed."""
        self._closed = True

    def _ensure_open(self) -> None:
        if self._closed:
            raise RuntimeError("RedisNonceStore is closed")

    def nonce_key(self, issuer: str, nonce: str) -> str:
        """Return the Redis key for ``(issuer, nonce)``."""
        issuer_hex = str(issuer).encode("utf-8").hex()
        nonce_hex = str(nonce).encode("utf-8").hex()
        return f"{self._nonce_key_prefix}{issuer_hex}:{nonce_hex}"

    def decode_nonce_key(self, key: object) -> tuple[str, str] | None:
        """Return ``(issuer, nonce)`` for a key of this store, or ``None``."""
        text = _as_text(key)
        if not text.startswith(self._nonce_key_prefix):
            return None
        parts = text[len(self._nonce_key_prefix) :].split(":")
        if len(parts) != 2:
            return None
        try:
            issuer = bytes.fromhex(parts[0]).decode("utf-8")
            nonce = bytes.fromhex(parts[1]).decode("utf-8")
        except ValueError:
            return None
        if not issuer or not nonce:
            return None
        return issuer, nonce

    def contains(self, issuer: str, nonce: str, now_epoch: int) -> bool:
        self._ensure_open()
        issuer_s, nonce_s = str(issuer), str(nonce)
        if not issuer_s or not nonce_s:
            return False
        return int(self._client.exists(self.nonce_key(issuer_s, nonce_s))) > 0

    def record(
        self,
        issuer: str,
        nonce: str,
        exp_epoch: int,
        now_epoch: int | None = None,
    ) -> bool:
        self._ensure_open()
        now = _effective_now(now_epoch)
        issuer_s, nonce_s, exp = str(issuer), str(nonce), int(exp_epoch)
        if not _is_claimable(issuer_s, nonce_s, exp, now):
            return False
        ttl = max(1, exp - now)
        reply = self._client.set(self.nonce_key(issuer_s, nonce_s), "1", nx=True, ex=ttl)
        return bool(reply)

    def record_batch(
        self,
        entries: Sequence[tuple[str, str, int]],
        now_epoch: int | None = None,
    ) -> tuple[bool, tuple[str, str] | None]:
        self._ensure_open()
        if not entries:
            return True, None
        now = _effective_now(now_epoch)
        normalized, rejected = _prepare_batch(entries, now)
        if rejected is not None:
            return False, rejected
        keys = [self.nonce_key(issuer, nonce) for issuer, nonce, _exp in normalized]
        ttls = [max(1, exp - now) for _issuer, _nonce, exp in normalized]
        reply = self._client.eval(LUA_CLAIM_BATCH, len(keys), *keys, *ttls)
        conflict_index = int(_as_text(reply))
        if conflict_index == 0:
            return True, None
        if 1 <= conflict_index <= len(normalized):
            issuer, nonce, _exp = normalized[conflict_index - 1]
            return False, (issuer, nonce)
        raise RuntimeError(f"unexpected reply from LUA_CLAIM_BATCH: {reply!r}")

    def all_active(self, now_epoch: int) -> list[tuple[str, str]]:
        self._ensure_open()
        pairs: set[tuple[str, str]] = set()
        for key in self._client.scan_iter(match=f"{self._nonce_key_prefix}*"):
            decoded = self.decode_nonce_key(key)
            if decoded is not None:
                pairs.add(decoded)
        return sorted(pairs)

    def prune(self, now_epoch: int) -> int:
        """Return ``0``: the Redis server TTL already removes expired nonce keys."""
        self._ensure_open()
        return 0

    @staticmethod
    def _decode_receipt_envelope(raw: object) -> tuple[int, str]:
        envelope = json.loads(_as_text(raw))
        if not isinstance(envelope, dict):
            raise ValueError("Stored execution receipt envelope must be a JSON object")
        executed_at = envelope.get("executed_at")
        receipt_json = envelope.get("receipt_json")
        if isinstance(executed_at, bool) or not isinstance(executed_at, int):
            raise ValueError("Stored execution receipt envelope has no integer executed_at")
        if not isinstance(receipt_json, str):
            raise ValueError("Stored execution receipt envelope has no receipt_json string")
        return executed_at, receipt_json

    def store_receipt(
        self,
        receipt_id: str,
        receipt: dict[str, Any],
        executed_at: int,
    ) -> None:
        self._ensure_open()
        envelope = json.dumps(
            {
                "executed_at": int(executed_at),
                "receipt_json": json.dumps(receipt, sort_keys=True),
            },
            sort_keys=True,
        )
        self._client.hset(self._receipts_key, str(receipt_id), envelope)

    def get_receipt(self, receipt_id: str) -> dict[str, Any] | None:
        self._ensure_open()
        raw = self._client.hget(self._receipts_key, str(receipt_id))
        if raw is None:
            return None
        _executed_at, receipt_json = self._decode_receipt_envelope(raw)
        return _deserialize_receipt(receipt_json)

    def list_receipts(self, limit: int = 100) -> list[dict[str, Any]]:
        self._ensure_open()
        if limit <= 0:
            return []
        raw_items = self._client.hgetall(self._receipts_key) or {}
        decoded: list[tuple[int, str, str]] = []
        for raw_id, raw_envelope in raw_items.items():
            executed_at, receipt_json = self._decode_receipt_envelope(raw_envelope)
            decoded.append((executed_at, _as_text(raw_id), receipt_json))
        decoded.sort(key=lambda item: (-item[0], item[1]))
        return [_deserialize_receipt(receipt_json) for _ts, _rid, receipt_json in decoded[:limit]]
