"""High-availability replay protection: PostgresNonceStore and RedisNonceStore.

Both adapters are exercised fully offline:

- :class:`SQLiteDBAPIConnection` is a DBAPI-2.0 adapter over :mod:`sqlite3` that
  accepts the psycopg paramstyle (``%s``) and translates it to ``?``. It runs the
  exact SQL text that :class:`PostgresNonceStore` sends to PostgreSQL.
- :class:`AtomicFakeRedis` is an in-memory Redis double. One lock makes every
  command atomic, ``SET NX EX`` honours a controllable server clock, and
  ``EVAL`` of :data:`LUA_CLAIM_BATCH` runs as one atomic step, as on a real
  Redis server.

The race tests drive one identical ``ProofBundle`` through ``ActionGuard`` from
many threads (and processes) sharing one store and assert that exactly one
caller is allowed.
"""

from __future__ import annotations

import fnmatch
import json
import multiprocessing
import sqlite3
import subprocess
import sys
import threading
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest

import qadar
from qadar import ActionGuard, AttestationIssuer, ProofBundle, Verdict
from qadar.store import LUA_CLAIM_BATCH, NonceStore, PostgresNonceStore, RedisNonceStore

NOW = 1_765_000_000
EXP = 2_000_000_000
DEPLOY_RULES = "builtin:proof-carrying-deploy"
REPO_ROOT = Path(__file__).resolve().parents[1]


# ---------------------------------------------------------------------------
# SQLite DBAPI-2.0 adapter speaking the psycopg paramstyle (%s)
# ---------------------------------------------------------------------------


class SQLiteDBAPIConnection:
    """DBAPI-2.0 connection over sqlite3 that accepts ``%s`` placeholders.

    ``fail_on`` / ``fail_on_count`` inject a driver error on the n-th statement
    that contains the given SQL fragment, to test rollback and fail-closed paths.
    """

    def __init__(
        self,
        database: str,
        *,
        fail_on: str | None = None,
        fail_on_count: int = 1,
    ) -> None:
        self.raw = sqlite3.connect(
            database,
            timeout=60.0,
            isolation_level="IMMEDIATE",
            check_same_thread=False,
        )
        self.executed: list[str] = []
        self.commits = 0
        self.rollbacks = 0
        self.closed = False
        self.fail_on = fail_on
        self.fail_on_count = fail_on_count
        self._fail_matches = 0

    def cursor(self) -> SQLiteDBAPICursor:
        return SQLiteDBAPICursor(self)

    def commit(self) -> None:
        self.commits += 1
        self.raw.commit()

    def rollback(self) -> None:
        self.rollbacks += 1
        self.raw.rollback()

    def close(self) -> None:
        self.closed = True
        self.raw.close()

    def _before_execute(self, sql: str) -> None:
        self.executed.append(sql)
        if self.fail_on is not None and self.fail_on in sql:
            self._fail_matches += 1
            if self._fail_matches >= self.fail_on_count:
                raise sqlite3.OperationalError(f"injected driver failure on: {self.fail_on}")


class SQLiteDBAPICursor:
    """DBAPI-2.0 cursor translating ``%s`` placeholders to sqlite3 ``?``."""

    def __init__(self, conn: SQLiteDBAPIConnection) -> None:
        self._conn = conn
        self._cur = conn.raw.cursor()

    @property
    def rowcount(self) -> int:
        return self._cur.rowcount

    def execute(self, sql: str, params: tuple[Any, ...] | list[Any] = ()) -> SQLiteDBAPICursor:
        assert "?" not in sql, "PostgresNonceStore must use the %s paramstyle"
        self._conn._before_execute(sql)
        self._cur.execute(sql.replace("%s", "?"), tuple(params))
        return self

    def fetchone(self) -> Any:
        return self._cur.fetchone()

    def fetchall(self) -> list[Any]:
        return self._cur.fetchall()

    def close(self) -> None:
        self._cur.close()


# ---------------------------------------------------------------------------
# Atomic in-memory Redis double
# ---------------------------------------------------------------------------


class AtomicFakeRedis:
    """Thread-safe in-memory Redis double with a controllable server clock."""

    def __init__(self, *, decode_responses: bool = False, now: int = NOW) -> None:
        self._lock = threading.RLock()
        self._strings: dict[str, tuple[str, int | None]] = {}
        self._hashes: dict[str, dict[str, str]] = {}
        self.decode_responses = decode_responses
        self.now = now
        self.calls: list[tuple[str, tuple[Any, ...], dict[str, Any]]] = []
        self.fail_on: set[str] = set()

    def advance(self, seconds: int) -> None:
        with self._lock:
            self.now += seconds

    def _command(self, name: str, args: tuple[Any, ...], kwargs: dict[str, Any]) -> None:
        self.calls.append((name, args, kwargs))
        if name in self.fail_on:
            raise ConnectionError(f"injected redis failure on {name}")

    def _out(self, value: str) -> str | bytes:
        return value if self.decode_responses else value.encode("utf-8")

    def _alive(self, key: str) -> bool:
        entry = self._strings.get(key)
        if entry is None:
            return False
        _value, expires_at = entry
        if expires_at is not None and expires_at <= self.now:
            del self._strings[key]
            return False
        return True

    def _set(self, key: str, value: str, ex: int | None) -> None:
        if ex is not None and (isinstance(ex, bool) or not isinstance(ex, int) or ex < 1):
            raise ValueError(f"ERR invalid expire time in 'set' command: {ex!r}")
        self._strings[key] = (value, None if ex is None else self.now + ex)

    def command_names(self) -> list[str]:
        return [name for name, _args, _kwargs in self.calls]

    def set(
        self,
        name: str,
        value: Any,
        ex: int | None = None,
        nx: bool = False,
    ) -> bool | None:
        with self._lock:
            self._command("set", (name, value), {"ex": ex, "nx": nx})
            if nx and self._alive(name):
                return None
            self._set(str(name), str(value), ex)
            return True

    def get(self, name: str) -> str | bytes | None:
        with self._lock:
            self._command("get", (name,), {})
            if not self._alive(name):
                return None
            return self._out(self._strings[name][0])

    def exists(self, *names: str) -> int:
        with self._lock:
            self._command("exists", names, {})
            return sum(1 for name in names if self._alive(name))

    def delete(self, *names: str) -> int:
        with self._lock:
            self._command("delete", names, {})
            removed = 0
            for name in names:
                if self._alive(name):
                    del self._strings[name]
                    removed += 1
                removed += 1 if self._hashes.pop(name, None) is not None else 0
            return removed

    def scan_iter(self, match: str | None = None, count: int | None = None) -> Iterator[Any]:
        with self._lock:
            self._command("scan_iter", (), {"match": match, "count": count})
            keys = [key for key in list(self._strings) if self._alive(key)]
            keys.extend(self._hashes)
        selected = [key for key in keys if match is None or fnmatch.fnmatchcase(key, match)]
        return iter([self._out(key) for key in selected])

    def eval(self, script: str, numkeys: int, *keys_and_args: Any) -> int:
        with self._lock:
            self._command("eval", (script, numkeys, *keys_and_args), {})
            if script != LUA_CLAIM_BATCH:
                raise ValueError("NOSCRIPT the Redis double only runs LUA_CLAIM_BATCH")
            keys = [str(k) for k in keys_and_args[:numkeys]]
            argv = list(keys_and_args[numkeys:])
            for index, key in enumerate(keys, start=1):
                if self._alive(key):
                    return index
            for key, ttl in zip(keys, argv, strict=True):
                self._set(key, "1", int(ttl))
            return 0

    def hset(self, name: str, key: str, value: str) -> int:
        with self._lock:
            self._command("hset", (name, key, value), {})
            bucket = self._hashes.setdefault(name, {})
            created = 0 if key in bucket else 1
            bucket[key] = str(value)
            return created

    def hget(self, name: str, key: str) -> str | bytes | None:
        with self._lock:
            self._command("hget", (name, key), {})
            value = self._hashes.get(name, {}).get(key)
            return None if value is None else self._out(value)

    def hgetall(self, name: str) -> dict[Any, Any]:
        with self._lock:
            self._command("hgetall", (name,), {})
            return {self._out(k): self._out(v) for k, v in self._hashes.get(name, {}).items()}


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------


def _nonce_rows(conn: SQLiteDBAPIConnection, table: str = "qadar_nonces") -> list[tuple[Any, ...]]:
    return conn.raw.execute(
        f"SELECT issuer, nonce, exp_epoch FROM {table} ORDER BY issuer, nonce"
    ).fetchall()


def _make_issuers() -> tuple[AttestationIssuer, AttestationIssuer]:
    return AttestationIssuer.generate("ci-runner"), AttestationIssuer.generate("human-approver")


def _trusted(ci: AttestationIssuer, human: AttestationIssuer) -> dict[str, str]:
    return {"ci-runner": ci.public_key_hex, "human-approver": human.public_key_hex}


def _make_bundle(
    ci: AttestationIssuer,
    human: AttestationIssuer,
    *,
    ci_nonce: str = "ha-ci-1",
    human_nonce: str = "ha-human-1",
) -> ProofBundle:
    bundle = ProofBundle()
    bundle.add(
        ci.attest(
            predicate="tests_passed",
            entity_key="payments",
            state_hash="sha:def456",
            run_id="r1",
            seq=1,
            exp=EXP,
            nonce=ci_nonce,
        )
    )
    bundle.add(
        human.attest(
            predicate="human_approved",
            entity_key="payments",
            state_hash="sha:def456",
            run_id="r1",
            seq=2,
            exp=EXP,
            nonce=human_nonce,
        )
    )
    return bundle


def _guard(trusted: dict[str, str], store: NonceStore) -> ActionGuard:
    return ActionGuard(trusted_issuers=trusted, rules=DEPLOY_RULES, nonce_store=store)


def _verify(guard: ActionGuard, bundle: ProofBundle) -> Verdict:
    return guard.verify(
        tool="deploy.prod",
        entity_key="payments",
        state_hash="sha:def456",
        proof=bundle,
        now_epoch=NOW,
    )


def _race(workers: int, attempt: Callable[[int], Verdict]) -> list[Verdict]:
    barrier = threading.Barrier(workers, timeout=60)

    def run(index: int) -> Verdict:
        barrier.wait()
        return attempt(index)

    with ThreadPoolExecutor(max_workers=workers) as pool:
        return list(pool.map(run, range(workers)))


def _assert_exactly_one_allowed(verdicts: list[Verdict]) -> None:
    allowed = [v for v in verdicts if v.allowed]
    denied = [v for v in verdicts if not v.allowed]
    assert len(allowed) == 1
    assert len(denied) == len(verdicts) - 1
    for verdict in denied:
        assert any(r.reason == "replay_nonce" for r in verdict.rejected_attestations)


@pytest.fixture
def pg_conn(tmp_path: Path) -> Iterator[SQLiteDBAPIConnection]:
    conn = SQLiteDBAPIConnection(str(tmp_path / "pg.db"))
    try:
        yield conn
    finally:
        if not conn.closed:
            conn.close()


@pytest.fixture
def pg_store(pg_conn: SQLiteDBAPIConnection) -> Iterator[PostgresNonceStore]:
    store = PostgresNonceStore(pg_conn, init_schema=True)
    try:
        yield store
    finally:
        store.close()


@pytest.fixture(params=[False, True], ids=["bytes-replies", "str-replies"])
def fake_redis(request: pytest.FixtureRequest) -> AtomicFakeRedis:
    return AtomicFakeRedis(decode_responses=bool(request.param))


@pytest.fixture
def redis_store(fake_redis: AtomicFakeRedis) -> RedisNonceStore:
    return RedisNonceStore(fake_redis)


# ---------------------------------------------------------------------------
# Packaging
# ---------------------------------------------------------------------------


def test_import_does_not_load_database_drivers() -> None:
    code = (
        "import json, sys\n"
        "import qadar, qadar.store\n"
        "from qadar import PostgresNonceStore, RedisNonceStore\n"
        "loaded = sorted(m for m in sys.modules\n"
        "                if m.split('.')[0] in {'psycopg', 'psycopg2', 'redis'})\n"
        "print(json.dumps(loaded))\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", code],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert json.loads(proc.stdout.strip().splitlines()[-1]) == []


def test_package_reexports_ha_stores() -> None:
    assert qadar.PostgresNonceStore is PostgresNonceStore
    assert qadar.RedisNonceStore is RedisNonceStore
    assert "PostgresNonceStore" in qadar.__all__
    assert "RedisNonceStore" in qadar.__all__


def test_ha_stores_satisfy_nonce_store_protocol(
    pg_store: PostgresNonceStore, redis_store: RedisNonceStore
) -> None:
    assert isinstance(pg_store, NonceStore)
    assert isinstance(redis_store, NonceStore)


# ---------------------------------------------------------------------------
# PostgresNonceStore
# ---------------------------------------------------------------------------


class TestPostgresNonceStore:
    def test_init_schema_creates_tables_and_expiry_index(
        self, pg_conn: SQLiteDBAPIConnection
    ) -> None:
        store = PostgresNonceStore(pg_conn)
        assert pg_conn.executed == []
        store.init_schema()
        store.init_schema()  # idempotent
        objects = {
            (row[0], row[1])
            for row in pg_conn.raw.execute("SELECT type, name FROM sqlite_master").fetchall()
        }
        assert ("table", "qadar_nonces") in objects
        assert ("table", "qadar_receipts") in objects
        assert ("index", "qadar_nonces_exp_epoch_idx") in objects
        assert ("index", "qadar_receipts_executed_at_idx") in objects
        index_sql = pg_conn.raw.execute(
            "SELECT sql FROM sqlite_master WHERE name = 'qadar_nonces_exp_epoch_idx'"
        ).fetchone()[0]
        assert "(exp_epoch)" in index_sql
        assert pg_conn.commits >= 2

    def test_custom_table_prefix(self, pg_conn: SQLiteDBAPIConnection) -> None:
        store = PostgresNonceStore(pg_conn, table_prefix="tenant_a", init_schema=True)
        assert store.table_prefix == "tenant_a"
        assert store.nonces_table == "tenant_a_nonces"
        assert store.receipts_table == "tenant_a_receipts"
        assert store.record("ci", "n1", exp_epoch=EXP, now_epoch=NOW) is True
        assert _nonce_rows(pg_conn, "tenant_a_nonces") == [("ci", "n1", EXP)]

    @pytest.mark.parametrize(
        "bad_prefix",
        [
            "qadar; DROP TABLE qadar_nonces; --",
            "1qadar",
            "",
            "qa-dar",
            "qadar\n",
            "a" * 64,
            'qadar"x',
            "qa dar",
            "na\u00efve",
            "qadar_nonces --",
        ],
    )
    def test_rejects_unsafe_table_prefix(
        self, pg_conn: SQLiteDBAPIConnection, bad_prefix: str
    ) -> None:
        with pytest.raises(ValueError, match="invalid SQL identifier"):
            PostgresNonceStore(pg_conn, table_prefix=bad_prefix, init_schema=True)
        assert pg_conn.executed == []

    def test_rejects_non_string_prefix_and_overlong_derived_names(
        self, pg_conn: SQLiteDBAPIConnection
    ) -> None:
        with pytest.raises(ValueError, match="invalid SQL identifier"):
            PostgresNonceStore(pg_conn, table_prefix=123)  # type: ignore[arg-type]
        # A 60-character prefix is valid alone but its derived names exceed 63 chars.
        with pytest.raises(ValueError, match="invalid SQL identifier"):
            PostgresNonceStore(pg_conn, table_prefix="a" * 60)
        assert pg_conn.executed == []

    def test_rejects_connection_without_cursor(self) -> None:
        with pytest.raises(TypeError, match="DBAPI"):
            PostgresNonceStore(object())
        with pytest.raises(TypeError, match="DBAPI"):
            PostgresNonceStore(lambda: object())

    def test_uses_postgres_idiomatic_parameterized_sql(
        self, pg_store: PostgresNonceStore, pg_conn: SQLiteDBAPIConnection
    ) -> None:
        pg_conn.executed.clear()
        assert pg_store.record("ci'; DROP TABLE qadar_nonces; --", "n1", EXP, now_epoch=NOW)
        delete_sql, insert_sql = pg_conn.executed
        assert delete_sql.startswith("DELETE FROM qadar_nonces WHERE issuer = %s AND nonce = %s")
        assert "exp_epoch <= %s" in delete_sql
        assert insert_sql.startswith(
            "INSERT INTO qadar_nonces (issuer, nonce, exp_epoch, recorded_at) "
            "VALUES (%s, %s, %s, %s)"
        )
        assert insert_sql.endswith("ON CONFLICT (issuer, nonce) DO NOTHING")
        assert all("DROP" not in sql for sql in pg_conn.executed)
        assert _nonce_rows(pg_conn) == [("ci'; DROP TABLE qadar_nonces; --", "n1", EXP)]

    def test_record_once_and_reject_replay(
        self, pg_store: PostgresNonceStore, pg_conn: SQLiteDBAPIConnection
    ) -> None:
        assert pg_store.contains("ci", "n1", now_epoch=NOW) is False
        assert pg_store.record("ci", "n1", exp_epoch=EXP, now_epoch=NOW) is True
        rollbacks = pg_conn.rollbacks
        assert pg_store.record("ci", "n1", exp_epoch=EXP, now_epoch=NOW + 1) is False
        assert pg_store.record("ci", "n1", exp_epoch=EXP + 9, now_epoch=NOW + 2) is False
        assert pg_conn.rollbacks == rollbacks + 2
        assert pg_store.contains("ci", "n1", now_epoch=NOW) is True
        assert pg_store.record("other", "n1", exp_epoch=EXP, now_epoch=NOW) is True
        assert _nonce_rows(pg_conn) == [("ci", "n1", EXP), ("other", "n1", EXP)]

    def test_record_without_now_uses_wall_clock(self, pg_store: PostgresNonceStore) -> None:
        assert pg_store.record("ci", "wall", exp_epoch=EXP) is True
        assert pg_store.record("ci", "wall", exp_epoch=EXP) is False
        assert pg_store.record("ci", "past", exp_epoch=1_000) is False

    def test_rejects_expired_or_empty_claims_without_writing(
        self, pg_store: PostgresNonceStore, pg_conn: SQLiteDBAPIConnection
    ) -> None:
        pg_conn.executed.clear()
        assert pg_store.record("ci", "n1", exp_epoch=NOW, now_epoch=NOW) is False
        assert pg_store.record("ci", "n1", exp_epoch=NOW - 1, now_epoch=NOW) is False
        assert pg_store.record("", "n1", exp_epoch=EXP, now_epoch=NOW) is False
        assert pg_store.record("ci", "", exp_epoch=EXP, now_epoch=NOW) is False
        assert pg_store.record_batch([("ci", "ok", EXP), ("ci", "late", NOW)], now_epoch=NOW) == (
            False,
            ("ci", "late"),
        )
        assert pg_conn.executed == []
        assert _nonce_rows(pg_conn) == []

    def test_expired_nonce_is_reclaimed(
        self, pg_store: PostgresNonceStore, pg_conn: SQLiteDBAPIConnection
    ) -> None:
        assert pg_store.record("ci", "n1", exp_epoch=NOW + 10, now_epoch=NOW) is True
        assert pg_store.record("ci", "n1", exp_epoch=NOW + 50, now_epoch=NOW + 9) is False
        # At NOW + 10 the old row is expired: DELETE + INSERT in one transaction.
        assert pg_store.record("ci", "n1", exp_epoch=NOW + 100, now_epoch=NOW + 10) is True
        assert _nonce_rows(pg_conn) == [("ci", "n1", NOW + 100)]
        assert pg_store.contains("ci", "n1", now_epoch=NOW + 99) is True
        assert pg_store.record_batch([("ci", "n1", NOW + 500)], now_epoch=NOW + 100) == (True, None)
        assert _nonce_rows(pg_conn) == [("ci", "n1", NOW + 500)]

    def test_record_batch_commits_all_entries(
        self, pg_store: PostgresNonceStore, pg_conn: SQLiteDBAPIConnection
    ) -> None:
        assert pg_store.record_batch([], now_epoch=NOW) == (True, None)
        entries = [("ci", "n1", EXP), ("human", "n2", EXP), ("sec", "n3", EXP)]
        assert pg_store.record_batch(entries, now_epoch=NOW) == (True, None)
        assert _nonce_rows(pg_conn) == [("ci", "n1", EXP), ("human", "n2", EXP), ("sec", "n3", EXP)]
        assert pg_store.record_batch(entries, now_epoch=NOW) == (False, ("ci", "n1"))

    def test_record_batch_rolls_back_on_second_entry_conflict(
        self, pg_store: PostgresNonceStore, pg_conn: SQLiteDBAPIConnection
    ) -> None:
        assert pg_store.record("human", "n2", exp_epoch=EXP, now_epoch=NOW) is True
        rollbacks = pg_conn.rollbacks
        result = pg_store.record_batch(
            [("ci", "n1", EXP), ("human", "n2", EXP), ("sec", "n3", EXP)],
            now_epoch=NOW,
        )
        assert result == (False, ("human", "n2"))
        assert pg_conn.rollbacks == rollbacks + 1
        # The first entry was inserted inside the transaction and rolled back.
        assert _nonce_rows(pg_conn) == [("human", "n2", EXP)]
        assert pg_store.contains("ci", "n1", now_epoch=NOW) is False

    def test_record_batch_rejects_in_batch_duplicate_without_sql(
        self, pg_store: PostgresNonceStore, pg_conn: SQLiteDBAPIConnection
    ) -> None:
        pg_conn.executed.clear()
        result = pg_store.record_batch(
            [("ci", "n1", EXP), ("human", "n2", EXP), ("ci", "n1", EXP + 1)],
            now_epoch=NOW,
        )
        assert result == (False, ("ci", "n1"))
        assert pg_conn.executed == []
        assert _nonce_rows(pg_conn) == []

    def test_contains_all_active_and_prune(self, pg_store: PostgresNonceStore) -> None:
        assert pg_store.record("zeta", "n2", exp_epoch=2_000, now_epoch=900) is True
        assert pg_store.record("alpha", "n3", exp_epoch=1_000, now_epoch=900) is True
        assert pg_store.record("alpha", "n1", exp_epoch=1_500, now_epoch=900) is True
        assert pg_store.record("beta", "n0", exp_epoch=999, now_epoch=900) is True

        assert pg_store.contains("beta", "n0", now_epoch=1_000) is False
        assert pg_store.contains("alpha", "n1", now_epoch=1_000) is True
        assert pg_store.all_active(now_epoch=1_000) == [("alpha", "n1"), ("zeta", "n2")]
        assert pg_store.all_active(now_epoch=900) == [
            ("alpha", "n1"),
            ("alpha", "n3"),
            ("beta", "n0"),
            ("zeta", "n2"),
        ]

        assert pg_store.prune(now_epoch=1_000) == 2
        assert pg_store.prune(now_epoch=1_000) == 0
        assert pg_store.all_active(now_epoch=0) == [("alpha", "n1"), ("zeta", "n2")]

    def test_receipts_round_trip_order_and_upsert(self, pg_store: PostgresNonceStore) -> None:
        assert pg_store.get_receipt("missing") is None
        assert pg_store.list_receipts() == []
        r1 = {"receipt_id": "r-1", "tool": "deploy", "meta": {"env": "prod"}}
        r2 = {"receipt_id": "r-2", "tool": "migrate", "tags": ["db", "v2"]}
        r3 = {"receipt_id": "r-3", "tool": "delete", "note": "caf\u00e9"}
        pg_store.store_receipt("r-1", r1, executed_at=1_000)
        pg_store.store_receipt("r-2", r2, executed_at=3_000)
        pg_store.store_receipt("r-3", r3, executed_at=2_000)
        pg_store.store_receipt("r-0", {"receipt_id": "r-0"}, executed_at=2_000)

        assert pg_store.get_receipt("r-1") == r1
        assert pg_store.list_receipts() == [r2, {"receipt_id": "r-0"}, r3, r1]
        assert pg_store.list_receipts(limit=2) == [r2, {"receipt_id": "r-0"}]
        assert pg_store.list_receipts(limit=0) == []
        assert pg_store.list_receipts(limit=-1) == []

        pg_store.store_receipt("r-1", {"receipt_id": "r-1", "v": 2}, executed_at=9_000)
        assert pg_store.get_receipt("r-1") == {"receipt_id": "r-1", "v": 2}
        assert pg_store.list_receipts(limit=1) == [{"receipt_id": "r-1", "v": 2}]

    def test_driver_error_rolls_back_whole_batch_and_reraises(
        self, tmp_path: Path, pg_store: PostgresNonceStore
    ) -> None:
        pg_store.close()
        conn = SQLiteDBAPIConnection(
            str(tmp_path / "pg.db"), fail_on="INSERT INTO qadar_nonces", fail_on_count=2
        )
        store = PostgresNonceStore(conn)
        try:
            with pytest.raises(sqlite3.OperationalError, match="injected"):
                store.record_batch([("ci", "n1", EXP), ("human", "n2", EXP)], now_epoch=NOW)
            assert conn.rollbacks == 1
            assert _nonce_rows(conn) == []
            conn.fail_on = None
            assert store.record_batch([("ci", "n1", EXP)], now_epoch=NOW) == (True, None)
        finally:
            store.close()
            conn.close()

    def test_driver_error_through_action_guard_fails_closed(self, tmp_path: Path) -> None:
        conn = SQLiteDBAPIConnection(str(tmp_path / "guard_err.db"))
        store = PostgresNonceStore(conn, init_schema=True)
        ci, human = _make_issuers()
        guard = _guard(_trusted(ci, human), store)
        conn.fail_on = "INSERT INTO qadar_nonces"
        try:
            with pytest.raises(sqlite3.OperationalError):
                _verify(guard, _make_bundle(ci, human))
            assert _nonce_rows(conn) == []
            conn.fail_on = None
            assert _verify(guard, _make_bundle(ci, human)).allowed is True
        finally:
            conn.close()

    def test_connection_factory_is_owned_and_closed(self, tmp_path: Path) -> None:
        built: list[SQLiteDBAPIConnection] = []

        def factory() -> SQLiteDBAPIConnection:
            conn = SQLiteDBAPIConnection(str(tmp_path / "factory.db"))
            built.append(conn)
            return conn

        with PostgresNonceStore(factory, init_schema=True) as store:
            assert len(built) == 1
            assert store.record("ci", "n1", exp_epoch=EXP, now_epoch=NOW) is True
        assert built[0].closed is True
        store.close()  # idempotent
        with pytest.raises(RuntimeError, match="closed"):
            store.contains("ci", "n1", now_epoch=NOW)
        with pytest.raises(RuntimeError, match="closed"):
            store.record("ci", "n2", exp_epoch=EXP, now_epoch=NOW)

    def test_injected_connection_stays_open_after_close(
        self, pg_conn: SQLiteDBAPIConnection
    ) -> None:
        with PostgresNonceStore(pg_conn, init_schema=True) as store:
            assert store.record("ci", "n1", exp_epoch=EXP, now_epoch=NOW) is True
        assert pg_conn.closed is False
        with pytest.raises(RuntimeError, match="closed"):
            store.record_batch([("ci", "n2", EXP)], now_epoch=NOW)

    def test_restart_and_second_pod_block_replay(self, tmp_path: Path) -> None:
        db_path = str(tmp_path / "shared.db")
        ci, human = _make_issuers()
        trusted = _trusted(ci, human)
        bundle = _make_bundle(ci, human)

        conn_a = SQLiteDBAPIConnection(db_path)
        with PostgresNonceStore(conn_a, init_schema=True) as pod_a:
            assert _verify(_guard(trusted, pod_a), bundle).allowed is True
        conn_a.close()

        conn_b = SQLiteDBAPIConnection(db_path)
        try:
            with PostgresNonceStore(conn_b) as pod_b:
                assert pod_b.contains("ci-runner", "ha-ci-1", now_epoch=NOW) is True
                replay = _verify(_guard(trusted, pod_b), bundle)
                assert replay.allowed is False
                assert {r.reason for r in replay.rejected_attestations} == {"replay_nonce"}
        finally:
            conn_b.close()

    def test_thread_race_shared_store_admits_one(self, pg_store: PostgresNonceStore) -> None:
        workers = 12
        ci, human = _make_issuers()
        guard = _guard(_trusted(ci, human), pg_store)
        bundle = _make_bundle(ci, human)
        verdicts = _race(workers, lambda _i: _verify(guard, bundle))
        _assert_exactly_one_allowed(verdicts)
        assert pg_store.all_active(now_epoch=NOW) == [
            ("ci-runner", "ha-ci-1"),
            ("human-approver", "ha-human-1"),
        ]

    def test_thread_race_separate_connections_admits_one(self, tmp_path: Path) -> None:
        workers = 8
        db_path = str(tmp_path / "pods.db")
        with PostgresNonceStore(SQLiteDBAPIConnection(db_path), init_schema=True):
            pass
        ci, human = _make_issuers()
        trusted = _trusted(ci, human)
        bundle_json = _make_bundle(ci, human).to_json()
        conns = [SQLiteDBAPIConnection(db_path) for _ in range(workers)]
        guards = [_guard(trusted, PostgresNonceStore(conn)) for conn in conns]
        try:
            verdicts = _race(
                workers, lambda i: _verify(guards[i], ProofBundle.from_json(bundle_json))
            )
        finally:
            for conn in conns:
                conn.close()
        _assert_exactly_one_allowed(verdicts)

    def test_multiprocess_race_admits_one(self, tmp_path: Path) -> None:
        workers = 6
        db_path = str(tmp_path / "multiprocess.db")
        init_conn = SQLiteDBAPIConnection(db_path)
        init_conn.raw.execute("PRAGMA journal_mode=WAL")
        with PostgresNonceStore(init_conn, init_schema=True):
            pass
        init_conn.close()

        ci, human = _make_issuers()
        trusted = _trusted(ci, human)
        bundle_json = _make_bundle(ci, human).to_json()

        ctx = multiprocessing.get_context("spawn")
        barrier = ctx.Barrier(workers)
        results = ctx.Queue()
        procs = [
            ctx.Process(
                target=_multiprocess_worker,
                args=(db_path, trusted, bundle_json, barrier, results, worker_id),
            )
            for worker_id in range(workers)
        ]
        for proc in procs:
            proc.start()
        try:
            outcomes = [results.get(timeout=180) for _ in range(workers)]
        finally:
            for proc in procs:
                proc.join(timeout=60)
                if proc.is_alive():
                    proc.terminate()

        errors = [o for o in outcomes if o[1] is None]
        assert errors == []
        allowed = [o for o in outcomes if o[1] is True]
        denied = [o for o in outcomes if o[1] is False]
        assert len(allowed) == 1
        assert len(denied) == workers - 1
        assert all("replay_nonce" in reasons for _wid, _ok, reasons in denied)

        check = SQLiteDBAPIConnection(db_path)
        try:
            assert [(r[0], r[1]) for r in _nonce_rows(check)] == [
                ("ci-runner", "ha-ci-1"),
                ("human-approver", "ha-human-1"),
            ]
        finally:
            check.close()


def _multiprocess_worker(
    db_path: str,
    trusted: dict[str, str],
    bundle_json: str,
    barrier: Any,
    results: Any,
    worker_id: int,
) -> None:
    """Pod process: own connection, own PostgresNonceStore, shared database file."""
    conn = SQLiteDBAPIConnection(db_path)
    try:
        guard = _guard(trusted, PostgresNonceStore(conn))
        bundle = ProofBundle.from_json(bundle_json)
        barrier.wait(timeout=120)
        verdict = _verify(guard, bundle)
        reasons = [r.reason for r in verdict.rejected_attestations]
        results.put((worker_id, verdict.allowed, reasons))
    except BaseException as exc:
        results.put((worker_id, None, [repr(exc)]))
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# RedisNonceStore
# ---------------------------------------------------------------------------


class TestRedisNonceStore:
    @pytest.mark.parametrize(
        "bad_prefix",
        ["", "bad prefix", "a*b", "a?b", "a[b]", "a:b", "x" * 65, "-lead"],
    )
    def test_rejects_invalid_key_prefix(self, bad_prefix: str) -> None:
        with pytest.raises(ValueError, match="invalid key_prefix"):
            RedisNonceStore(AtomicFakeRedis(), key_prefix=bad_prefix)

    def test_record_uses_set_nx_ex_and_rejects_replay(
        self, redis_store: RedisNonceStore, fake_redis: AtomicFakeRedis
    ) -> None:
        assert redis_store.record("ci", "n1", exp_epoch=NOW + 120, now_epoch=NOW) is True
        name, args, kwargs = fake_redis.calls[-1]
        assert name == "set"
        assert args == (redis_store.nonce_key("ci", "n1"), "1")
        assert kwargs == {"ex": 120, "nx": True}
        assert redis_store.record("ci", "n1", exp_epoch=NOW + 999, now_epoch=NOW + 1) is False
        assert redis_store.contains("ci", "n1", now_epoch=NOW) is True
        assert redis_store.record("ci2", "n1", exp_epoch=NOW + 1, now_epoch=NOW) is True
        assert fake_redis.calls[-1][2] == {"ex": 1, "nx": True}

    def test_rejects_expired_or_empty_without_storing(
        self, redis_store: RedisNonceStore, fake_redis: AtomicFakeRedis
    ) -> None:
        assert redis_store.record("ci", "n1", exp_epoch=NOW, now_epoch=NOW) is False
        assert redis_store.record("ci", "n1", exp_epoch=NOW - 5, now_epoch=NOW) is False
        assert redis_store.record("", "n1", exp_epoch=EXP, now_epoch=NOW) is False
        assert redis_store.record("ci", "", exp_epoch=EXP, now_epoch=NOW) is False
        assert redis_store.record_batch([("ci", "n1", EXP), ("ci", "n2", NOW)], now_epoch=NOW) == (
            False,
            ("ci", "n2"),
        )
        assert fake_redis.calls == []
        assert redis_store.contains("", "n1", now_epoch=NOW) is False
        assert redis_store.all_active(now_epoch=NOW) == []

    def test_record_batch_is_one_atomic_lua_eval(
        self, redis_store: RedisNonceStore, fake_redis: AtomicFakeRedis
    ) -> None:
        assert redis_store.record_batch([], now_epoch=NOW) == (True, None)
        assert fake_redis.calls == []
        entries = [("ci", "n1", NOW + 60), ("human", "n2", NOW + 300)]
        assert redis_store.record_batch(entries, now_epoch=NOW) == (True, None)
        assert fake_redis.command_names() == ["eval"]
        _name, args, _kwargs = fake_redis.calls[0]
        key1 = redis_store.nonce_key("ci", "n1")
        key2 = redis_store.nonce_key("human", "n2")
        assert args == (LUA_CLAIM_BATCH, 2, key1, key2, 60, 300)
        assert redis_store.all_active(now_epoch=NOW) == [("ci", "n1"), ("human", "n2")]
        fake_redis.advance(60)
        assert redis_store.contains("ci", "n1", now_epoch=NOW + 60) is False
        assert redis_store.contains("human", "n2", now_epoch=NOW + 60) is True

    def test_lua_script_checks_every_key_before_any_set(self) -> None:
        assert LUA_CLAIM_BATCH.index("EXISTS") < LUA_CLAIM_BATCH.index("'SET'")
        assert "return i" in LUA_CLAIM_BATCH
        assert "'NX', 'EX', ARGV[i]" in LUA_CLAIM_BATCH

    def test_record_batch_conflict_writes_nothing(
        self, redis_store: RedisNonceStore, fake_redis: AtomicFakeRedis
    ) -> None:
        assert redis_store.record("human", "n2", exp_epoch=EXP, now_epoch=NOW) is True
        result = redis_store.record_batch(
            [("ci", "n1", EXP), ("human", "n2", EXP), ("sec", "n3", EXP)],
            now_epoch=NOW,
        )
        assert result == (False, ("human", "n2"))
        assert redis_store.all_active(now_epoch=NOW) == [("human", "n2")]
        assert redis_store.contains("ci", "n1", now_epoch=NOW) is False
        assert redis_store.contains("sec", "n3", now_epoch=NOW) is False

    def test_record_batch_rejects_in_batch_duplicate_without_eval(
        self, redis_store: RedisNonceStore, fake_redis: AtomicFakeRedis
    ) -> None:
        result = redis_store.record_batch(
            [("ci", "n1", EXP), ("human", "n2", EXP), ("ci", "n1", EXP)],
            now_epoch=NOW,
        )
        assert result == (False, ("ci", "n1"))
        assert "eval" not in fake_redis.command_names()
        assert redis_store.all_active(now_epoch=NOW) == []

    def test_key_encoding_is_injective_and_decodable(self, redis_store: RedisNonceStore) -> None:
        pairs = [("a:b", "c"), ("a", "b:c"), ("ci", "n*1?[x]"), ("caf\u00e9", "\u2603 nonce")]
        keys = {redis_store.nonce_key(i, n) for i, n in pairs}
        assert len(keys) == len(pairs)
        for issuer, nonce in pairs:
            assert redis_store.record(issuer, nonce, exp_epoch=EXP, now_epoch=NOW) is True
            key = redis_store.nonce_key(issuer, nonce)
            assert redis_store.decode_nonce_key(key) == (issuer, nonce)
            assert redis_store.decode_nonce_key(key.encode("utf-8")) == (issuer, nonce)
        assert redis_store.all_active(now_epoch=NOW) == sorted(pairs)
        assert redis_store.decode_nonce_key("other:nonce:61:62") is None
        assert redis_store.decode_nonce_key("qadar:nonce:zz:62") is None
        assert redis_store.decode_nonce_key("qadar:nonce:61") is None

    def test_all_active_ignores_foreign_keys_and_prune_is_server_side(
        self, redis_store: RedisNonceStore, fake_redis: AtomicFakeRedis
    ) -> None:
        other = RedisNonceStore(fake_redis, key_prefix="tenant-b")
        assert other.record("ci", "n1", exp_epoch=EXP, now_epoch=NOW) is True
        assert redis_store.record("ci", "short", exp_epoch=NOW + 10, now_epoch=NOW) is True
        assert redis_store.record("ci", "long", exp_epoch=NOW + 1_000, now_epoch=NOW) is True
        redis_store.store_receipt("r-1", {"receipt_id": "r-1"}, executed_at=NOW)
        assert redis_store.all_active(now_epoch=NOW) == [("ci", "long"), ("ci", "short")]
        fake_redis.advance(10)
        assert redis_store.prune(now_epoch=NOW + 10) == 0
        assert redis_store.all_active(now_epoch=NOW + 10) == [("ci", "long")]
        # An expired key no longer blocks a new claim of the same pair.
        assert redis_store.record("ci", "short", exp_epoch=NOW + 50, now_epoch=NOW + 10) is True
        assert other.all_active(now_epoch=NOW) == [("ci", "n1")]

    def test_receipts_round_trip_and_order(self, redis_store: RedisNonceStore) -> None:
        assert redis_store.get_receipt("missing") is None
        assert redis_store.list_receipts() == []
        r1 = {"receipt_id": "r-1", "tool": "deploy", "meta": {"env": "prod"}}
        r2 = {"receipt_id": "r-2", "note": "caf\u00e9"}
        redis_store.store_receipt("r-1", r1, executed_at=1_000)
        redis_store.store_receipt("r-2", r2, executed_at=3_000)
        redis_store.store_receipt("r-b", {"id": "b"}, executed_at=2_000)
        redis_store.store_receipt("r-a", {"id": "a"}, executed_at=2_000)
        r1["meta"]["env"] = "mutated"  # type: ignore[index]
        assert redis_store.get_receipt("r-1") == {
            "receipt_id": "r-1",
            "tool": "deploy",
            "meta": {"env": "prod"},
        }
        assert redis_store.list_receipts() == [
            r2,
            {"id": "a"},
            {"id": "b"},
            {"receipt_id": "r-1", "tool": "deploy", "meta": {"env": "prod"}},
        ]
        assert redis_store.list_receipts(limit=2) == [r2, {"id": "a"}]
        assert redis_store.list_receipts(limit=0) == []
        redis_store.store_receipt("r-1", {"v": 2}, executed_at=9_000)
        assert redis_store.list_receipts(limit=1) == [{"v": 2}]

    @pytest.mark.parametrize("failing_command", ["set", "eval", "exists", "scan_iter", "hset"])
    def test_client_exception_is_reraised(
        self,
        redis_store: RedisNonceStore,
        fake_redis: AtomicFakeRedis,
        failing_command: str,
    ) -> None:
        fake_redis.fail_on.add(failing_command)
        operations: dict[str, Callable[[], object]] = {
            "set": lambda: redis_store.record("ci", "n1", exp_epoch=EXP, now_epoch=NOW),
            "eval": lambda: redis_store.record_batch([("ci", "n1", EXP)], now_epoch=NOW),
            "exists": lambda: redis_store.contains("ci", "n1", now_epoch=NOW),
            "scan_iter": lambda: redis_store.all_active(now_epoch=NOW),
            "hset": lambda: redis_store.store_receipt("r", {}, executed_at=NOW),
        }
        with pytest.raises(ConnectionError, match="injected redis failure"):
            operations[failing_command]()
        fake_redis.fail_on.clear()
        assert redis_store.all_active(now_epoch=NOW) == []

    def test_client_exception_through_action_guard_fails_closed(
        self, redis_store: RedisNonceStore, fake_redis: AtomicFakeRedis
    ) -> None:
        ci, human = _make_issuers()
        guard = _guard(_trusted(ci, human), redis_store)
        fake_redis.fail_on.add("eval")
        with pytest.raises(ConnectionError):
            _verify(guard, _make_bundle(ci, human))
        assert redis_store.all_active(now_epoch=NOW) == []
        fake_redis.fail_on.clear()
        assert _verify(guard, _make_bundle(ci, human)).allowed is True

    def test_unexpected_eval_reply_fails_closed(self) -> None:
        class BadReplyRedis(AtomicFakeRedis):
            def eval(self, script: str, numkeys: int, *keys_and_args: Any) -> int:
                return 7

        store = RedisNonceStore(BadReplyRedis())
        with pytest.raises(RuntimeError, match="unexpected reply"):
            store.record_batch([("ci", "n1", EXP)], now_epoch=NOW)

    def test_context_manager_closes_store_not_client(self, fake_redis: AtomicFakeRedis) -> None:
        with RedisNonceStore(fake_redis, key_prefix="ctx") as store:
            assert store.key_prefix == "ctx"
            assert store.record("ci", "n1", exp_epoch=EXP, now_epoch=NOW) is True
        store.close()  # idempotent
        with pytest.raises(RuntimeError, match="closed"):
            store.contains("ci", "n1", now_epoch=NOW)
        with pytest.raises(RuntimeError, match="closed"):
            store.record_batch([("ci", "n2", EXP)], now_epoch=NOW)
        assert RedisNonceStore(fake_redis, key_prefix="ctx").contains("ci", "n1", NOW) is True

    def test_second_pod_blocks_replay(self, fake_redis: AtomicFakeRedis) -> None:
        ci, human = _make_issuers()
        trusted = _trusted(ci, human)
        bundle = _make_bundle(ci, human)
        assert _verify(_guard(trusted, RedisNonceStore(fake_redis)), bundle).allowed is True
        replay = _verify(_guard(trusted, RedisNonceStore(fake_redis)), bundle)
        assert replay.allowed is False
        assert {r.reason for r in replay.rejected_attestations} == {"replay_nonce"}

    def test_thread_race_admits_one(self, fake_redis: AtomicFakeRedis) -> None:
        workers = 12
        ci, human = _make_issuers()
        trusted = _trusted(ci, human)
        bundle_json = _make_bundle(ci, human).to_json()
        # One store per worker (one per pod) sharing one Redis server.
        guards = [_guard(trusted, RedisNonceStore(fake_redis)) for _ in range(workers)]
        verdicts = _race(workers, lambda i: _verify(guards[i], ProofBundle.from_json(bundle_json)))
        _assert_exactly_one_allowed(verdicts)
        assert RedisNonceStore(fake_redis).all_active(now_epoch=NOW) == [
            ("ci-runner", "ha-ci-1"),
            ("human-approver", "ha-human-1"),
        ]
