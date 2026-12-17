"""Tests for durable replay-protection NonceStore and execution receipt persistence."""

from __future__ import annotations

import sqlite3
import threading
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from qadar.store import InMemoryNonceStore, NonceStore, SQLiteNonceStore


@pytest.fixture(params=["memory", "sqlite"])
def store(request: pytest.FixtureRequest, tmp_path: Path) -> Iterator[NonceStore]:
    """Provide both InMemoryNonceStore and SQLiteNonceStore for contract parity tests."""
    if request.param == "memory":
        instance: InMemoryNonceStore | SQLiteNonceStore = InMemoryNonceStore()
    else:
        instance = SQLiteNonceStore(tmp_path / "parity.db")
    try:
        yield instance
    finally:
        instance.close()


class TestNonceStoreParity:
    """Contract parity tests enforced identically on InMemoryNonceStore and SQLiteNonceStore."""

    def test_implements_nonce_store_protocol(self, store: NonceStore) -> None:
        assert isinstance(store, NonceStore)

    def test_record_once_and_reject_replay(self, store: NonceStore) -> None:
        assert store.contains("ci-runner", "nonce-1", now_epoch=1_000) is False

        first = store.record("ci-runner", "nonce-1", exp_epoch=2_000, now_epoch=1_000)
        replay = store.record("ci-runner", "nonce-1", exp_epoch=2_000, now_epoch=1_001)
        replay_different_exp = store.record(
            "ci-runner", "nonce-1", exp_epoch=9_999, now_epoch=1_002
        )

        assert first is True
        assert replay is False
        assert replay_different_exp is False
        assert store.contains("ci-runner", "nonce-1", now_epoch=1_000) is True
        assert store.contains("ci-runner", "nonce-1", now_epoch=1_999) is True

    def test_issuer_and_nonce_are_scoped_together(self, store: NonceStore) -> None:
        assert store.record("issuer-a", "shared-nonce", exp_epoch=2_000, now_epoch=1_000) is True
        assert store.record("issuer-b", "shared-nonce", exp_epoch=2_000, now_epoch=1_000) is True
        assert store.record("issuer-a", "other-nonce", exp_epoch=2_000, now_epoch=1_000) is True

        assert store.record("issuer-a", "shared-nonce", exp_epoch=2_000, now_epoch=1_000) is False
        assert store.record("issuer-b", "shared-nonce", exp_epoch=2_000, now_epoch=1_000) is False
        assert store.all_active(now_epoch=1_500) == [
            ("issuer-a", "other-nonce"),
            ("issuer-a", "shared-nonce"),
            ("issuer-b", "shared-nonce"),
        ]

    def test_expiry_boundary_and_all_active_sorting(self, store: NonceStore) -> None:
        assert store.record("zeta", "n2", exp_epoch=2_000, now_epoch=900) is True
        assert store.record("alpha", "n3", exp_epoch=1_000, now_epoch=900) is True
        assert store.record("alpha", "n1", exp_epoch=1_500, now_epoch=900) is True
        assert store.record("beta", "n0", exp_epoch=999, now_epoch=900) is True

        # At now=1_000, exp <= 1_000 (999 and 1_000) are expired and excluded.
        assert store.contains("beta", "n0", now_epoch=1_000) is False
        assert store.contains("alpha", "n3", now_epoch=1_000) is False
        assert store.contains("alpha", "n1", now_epoch=1_000) is True
        assert store.contains("zeta", "n2", now_epoch=1_000) is True

        assert store.all_active(now_epoch=1_000) == [
            ("alpha", "n1"),
            ("zeta", "n2"),
        ]
        assert store.all_active(now_epoch=1_500) == [("zeta", "n2")]
        assert store.all_active(now_epoch=2_000) == []

    def test_prune_removes_expired_and_preserves_active(self, store: NonceStore) -> None:
        assert store.record("ci", "expired-early", exp_epoch=900, now_epoch=500) is True
        assert store.record("ci", "expired-boundary", exp_epoch=1_000, now_epoch=500) is True
        assert store.record("ci", "still-active", exp_epoch=1_001, now_epoch=500) is True
        assert store.record("review", "active-far", exp_epoch=5_000, now_epoch=500) is True

        deleted = store.prune(now_epoch=1_000)
        assert deleted == 2

        # Second prune at the same epoch deletes nothing.
        assert store.prune(now_epoch=1_000) == 0

        # Active entries remain intact and still block replay.
        assert store.all_active(now_epoch=1_000) == [
            ("ci", "still-active"),
            ("review", "active-far"),
        ]
        assert store.record("ci", "still-active", exp_epoch=9_000, now_epoch=1_000) is False

        # Pruned entries have been removed from storage.
        assert store.record("ci", "expired-boundary", exp_epoch=9_000, now_epoch=1_000) is True

    def test_receipt_store_get_and_list_ordering(self, store: NonceStore) -> None:
        assert store.get_receipt("missing") is None
        assert store.list_receipts() == []

        r1 = {"receipt_id": "r-1", "tool": "deploy", "allowed": True, "meta": {"env": "prod"}}
        r2 = {"receipt_id": "r-2", "tool": "migrate", "allowed": True, "tags": ["db", "v2"]}
        r3 = {"receipt_id": "r-3", "tool": "delete", "allowed": False, "reason": "stale"}

        store.store_receipt("r-1", r1, executed_at=1_000)
        store.store_receipt("r-2", r2, executed_at=3_000)
        store.store_receipt("r-3", r3, executed_at=2_000)

        # Mutating caller dict after store must not affect stored copy.
        r1["meta"]["env"] = "mutated"  # type: ignore[index]
        fetched_r1 = store.get_receipt("r-1")
        assert fetched_r1 == {
            "receipt_id": "r-1",
            "tool": "deploy",
            "allowed": True,
            "meta": {"env": "prod"},
        }

        # Mutating returned dict must not affect subsequent reads.
        assert fetched_r1 is not None
        fetched_r1["tool"] = "tampered"
        assert store.get_receipt("r-1") == {
            "receipt_id": "r-1",
            "tool": "deploy",
            "allowed": True,
            "meta": {"env": "prod"},
        }

        # Newest-first ordering by executed_at DESC.
        assert store.list_receipts() == [
            r2,
            r3,
            {
                "receipt_id": "r-1",
                "tool": "deploy",
                "allowed": True,
                "meta": {"env": "prod"},
            },
        ]
        assert store.list_receipts(limit=2) == [r2, r3]
        assert store.list_receipts(limit=0) == []
        assert store.list_receipts(limit=-5) == []

    def test_receipt_tie_break_and_upsert(self, store: NonceStore) -> None:
        store.store_receipt("rec-b", {"id": "rec-b", "v": 1}, executed_at=5_000)
        store.store_receipt("rec-a", {"id": "rec-a", "v": 1}, executed_at=5_000)
        assert store.list_receipts() == [{"id": "rec-a", "v": 1}, {"id": "rec-b", "v": 1}]

        store.store_receipt("rec-b", {"id": "rec-b", "v": 2}, executed_at=6_000)
        assert store.get_receipt("rec-b") == {"id": "rec-b", "v": 2}
        assert store.list_receipts() == [{"id": "rec-b", "v": 2}, {"id": "rec-a", "v": 1}]


class TestSQLiteNonceStoreDurabilityAndConcurrency:
    """SQLite-specific durability, PRAGMA, lifecycle, and concurrency guarantees."""

    def test_restart_persistence_blocks_replay(self, tmp_path: Path) -> None:
        db_path = tmp_path / "qadar.db"

        store_before = SQLiteNonceStore(db_path)
        assert store_before.record("ci-runner", "n-1", exp_epoch=2_000_000_000) is True
        store_before.close()

        store_after = SQLiteNonceStore(db_path)
        try:
            assert store_after.contains("ci-runner", "n-1", now_epoch=1_900_000_000) is True
            assert store_after.record("ci-runner", "n-1", exp_epoch=2_000_000_000) is False
            assert store_after.all_active(now_epoch=1_900_000_000) == [("ci-runner", "n-1")]
        finally:
            store_after.close()

    def test_wal_mode_and_pragmas_enabled(self, tmp_path: Path) -> None:
        db_path = tmp_path / "wal_check.db"
        with SQLiteNonceStore(db_path) as store:
            journal_mode = store._conn.execute("PRAGMA journal_mode;").fetchone()[0]
            synchronous = store._conn.execute("PRAGMA synchronous;").fetchone()[0]
            busy_timeout = store._conn.execute("PRAGMA busy_timeout;").fetchone()[0]

            assert str(journal_mode).lower() == "wal"
            assert int(synchronous) == 2  # FULL
            assert int(busy_timeout) == 5000

        # Verify journal mode persists on a fresh raw sqlite3 connection.
        with sqlite3.connect(str(db_path)) as raw_conn:
            persisted_mode = raw_conn.execute("PRAGMA journal_mode;").fetchone()[0]
            assert str(persisted_mode).lower() == "wal"

            indexes = {
                row[0]
                for row in raw_conn.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'index'"
                ).fetchall()
            }
            assert "idx_consumed_nonces_exp_epoch" in indexes
            assert "idx_execution_receipts_executed_at" in indexes

    def test_concurrency_race_shared_sqlite_instance(self, tmp_path: Path) -> None:
        db_path = tmp_path / "race_shared.db"
        workers = 20
        barrier = threading.Barrier(workers)

        with SQLiteNonceStore(db_path) as store:

            def attempt(_idx: int) -> bool:
                barrier.wait()
                return store.record("ci-runner", "race-nonce", exp_epoch=2_000_000_000)

            with ThreadPoolExecutor(max_workers=workers) as pool:
                results = list(pool.map(attempt, range(workers)))

        assert results.count(True) == 1
        assert results.count(False) == workers - 1

    def test_concurrency_race_separate_sqlite_connections(self, tmp_path: Path) -> None:
        db_path = tmp_path / "race_multi_conn.db"
        # Initialize schema first, then race 20 independent SQLiteNonceStore instances.
        with SQLiteNonceStore(db_path):
            pass

        workers = 20
        barrier = threading.Barrier(workers)

        def attempt(_idx: int) -> bool:
            with SQLiteNonceStore(db_path) as conn_store:
                barrier.wait()
                return conn_store.record("ci-runner", "race-nonce", exp_epoch=2_000_000_000)

        with ThreadPoolExecutor(max_workers=workers) as pool:
            results = list(pool.map(attempt, range(workers)))

        assert results.count(True) == 1
        assert results.count(False) == workers - 1

    def test_concurrency_race_in_memory_store(self) -> None:
        workers = 20
        barrier = threading.Barrier(workers)
        store = InMemoryNonceStore()

        def attempt(_idx: int) -> bool:
            barrier.wait()
            return store.record("ci-runner", "race-nonce", exp_epoch=2_000_000_000)

        with ThreadPoolExecutor(max_workers=workers) as pool:
            results = list(pool.map(attempt, range(workers)))

        assert results.count(True) == 1
        assert results.count(False) == workers - 1

    def test_receipt_persistence_across_restart(self, tmp_path: Path) -> None:
        db_path = tmp_path / "receipts.db"
        receipt_1 = {
            "receipt_id": "rcpt-001",
            "tool": "deploy_prod",
            "entity_key": "repo:acme/payments",
            "state_hash": "sha256:abcdef123456",
            "verdict": {"allowed": True, "accepted_attestation_count": 2},
            "nonces": [["ci-runner", "n-1"], ["sec-review", "n-2"]],
        }
        receipt_2 = {
            "receipt_id": "rcpt-002",
            "tool": "rotate_keys",
            "entity_key": "vault:prod",
            "verdict": {"allowed": True, "accepted_attestation_count": 1},
            "note": "café-✓",
        }

        with SQLiteNonceStore(db_path) as store_before:
            store_before.store_receipt("rcpt-001", receipt_1, executed_at=1_700_000_100)
            store_before.store_receipt("rcpt-002", receipt_2, executed_at=1_700_000_200)

        with SQLiteNonceStore(db_path) as store_after:
            assert store_after.get_receipt("rcpt-001") == receipt_1
            assert store_after.get_receipt("rcpt-002") == receipt_2
            assert store_after.get_receipt("rcpt-999") is None
            assert store_after.list_receipts(limit=10) == [receipt_2, receipt_1]

    def test_nested_parent_directory_and_closed_store_behavior(self, tmp_path: Path) -> None:
        db_path = tmp_path / "deep" / "nested" / "qadar.db"
        store = SQLiteNonceStore(db_path)
        assert Path(store.db_path) == db_path
        assert db_path.exists()

        store.close()
        # Closing twice is idempotent.
        store.close()

        with pytest.raises(RuntimeError, match="closed"):
            store.contains("ci", "n1", now_epoch=1_000)
        with pytest.raises(RuntimeError, match="closed"):
            store.record("ci", "n1", exp_epoch=2_000)
