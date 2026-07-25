"""Qadar session mutation-killing tests — HARDEN 1c.

Targets the 61 surviving session.py mutants by exercising:
- File-backed FindingLedger (append, recover, verify)
- Chain tamper detection
- QadarSession composition (both pillars + ledger + proofs)
- Edge cases: empty ledger, file I/O errors, malformed records

Each test targets specific mutation IDs identified via ``mutmut show``.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone

import pytest

from qadar.declass import DeclassPolicy
from qadar.domain import Finding, Label, Tier, ToolCallEvent
from qadar.engine import TaintEngine, _make_commitment
from qadar.monitor import MonitorSet
from qadar.proof import ProofEmitter
from qadar.session import (
    GENESIS,
    FindingLedger,
    QadarSession,
    _canonical_finding,
    _compute_chain_hash,
)
from qadar.sinks import SinkClassifier, SinkClassifierConfig
from qadar.sources import SourceDetector, SourceDetectorConfig

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

RUN_ID = "sess-run"
RUN_SALT = "sess-salt-42"


def _ev(event_id: str, tool: str, args: dict | None = None, **kw) -> ToolCallEvent:
    return ToolCallEvent(
        event_id=event_id,
        run_id=RUN_ID,
        parent_event_id=kw.get("parent_event_id"),
        ts=datetime.now(timezone.utc),
        tool=tool,
        args=args or {},
        result_ref=kw.get("result_ref", ""),
    )


def _finding(
    finding_id: str = "f-001",
    tier: Tier = Tier.CONFIRMED,
    source_ref: str = "src-1",
    sink_ref: str = "snk-1",
) -> Finding:
    return Finding(
        finding_id=finding_id,
        tier=tier,
        source_ref=source_ref,
        sink_ref=sink_ref,
        evidence={"provenance_path": ["src-1", "snk-1"]},
    )


def _engine():
    cfg = SourceDetectorConfig()
    cfg.sensitive_paths = {"/etc/secrets/a": Label.PAYMENT_KEY}
    source = SourceDetector(config=cfg, run_salt=RUN_SALT)
    sink_cfg = SinkClassifierConfig()
    return TaintEngine(
        source_detector=source,
        sink_classifier=SinkClassifier(config=sink_cfg),
        declass_policy=DeclassPolicy(),
        run_id=RUN_ID,
        run_salt=RUN_SALT,
    )


# ===========================================================================
# _canonical_finding
# ===========================================================================


class TestCanonicalFinding:
    def test_canonical_includes_all_fields(self):
        """_canonical_finding serializes all integrity fields."""
        f = _finding()
        data = _canonical_finding(f)
        parsed = json.loads(data)
        assert parsed["finding_id"] == "f-001"
        assert parsed["tier"] == Tier.CONFIRMED.value
        assert parsed["source_ref"] == "src-1"
        assert parsed["sink_ref"] == "snk-1"
        assert parsed["data_class"] is None
        assert parsed["contract_id"] is None
        assert "evidence" in parsed

    def test_canonical_is_deterministic(self):
        """Same finding → same canonical bytes."""
        f1 = _finding()
        f2 = _finding()
        assert _canonical_finding(f1) == _canonical_finding(f2)

    def test_canonical_different_findings_differ(self):
        """Different findings → different canonical bytes."""
        f1 = _finding(finding_id="f-001")
        f2 = _finding(finding_id="f-002")
        assert _canonical_finding(f1) != _canonical_finding(f2)


# ===========================================================================
# _compute_chain_hash
# ===========================================================================


class TestComputeChainHash:
    def test_compute_is_deterministic(self):
        h1 = _compute_chain_hash("abc", "def")
        h2 = _compute_chain_hash("abc", "def")
        assert h1 == h2

    def test_compute_depends_on_prev(self):
        h1 = _compute_chain_hash("abc", "def")
        h2 = _compute_chain_hash("xyz", "def")
        assert h1 != h2

    def test_compute_depends_on_content(self):
        h1 = _compute_chain_hash("abc", "def")
        h2 = _compute_chain_hash("abc", "ghi")
        assert h1 != h2


# ===========================================================================
# FindingLedger — in-memory mode
# ===========================================================================


class TestFindingLedgerInMemory:
    def test_append_returns_tail_hash(self):
        ledger = FindingLedger()
        h = ledger.append(_finding())
        assert isinstance(h, str)
        assert len(h) == 64  # SHA-256 hex
        assert h == ledger.tail_hash

    def test_chain_is_deterministic(self):
        """Same findings → same tail hash."""
        ledger1 = FindingLedger()
        ledger2 = FindingLedger()
        for ledger in (ledger1, ledger2):
            ledger.append(_finding("f-001"))
            ledger.append(_finding("f-002"))
        assert ledger1.tail_hash == ledger2.tail_hash

    def test_verify_empty_ledger(self):
        assert FindingLedger().verify_chain()

    def test_verify_after_append(self):
        ledger = FindingLedger()
        ledger.append(_finding())
        assert ledger.verify_chain()

    def test_verify_multiple_records(self):
        ledger = FindingLedger()
        for i in range(5):
            ledger.append(_finding(f"f-{i:03d}"))
        assert ledger.verify_chain()

    def test_verify_detects_prev_hash_tamper(self):
        ledger = FindingLedger()
        ledger.append(_finding())
        # Tamper: modify a prev_hash in records
        ledger._records[0]["prev_hash"] = "deadbeef"
        assert not ledger.verify_chain()

    def test_verify_detects_hash_tamper(self):
        ledger = FindingLedger()
        ledger.append(_finding())
        ledger._records[0]["hash"] = "deadbeef"
        assert not ledger.verify_chain()

    def test_verify_detects_content_tamper(self):
        ledger = FindingLedger()
        ledger.append(_finding())
        ledger._records[0]["finding_id"] = "hacked-id"
        assert not ledger.verify_chain()

    def test_tail_hash_starts_at_genesis(self):
        ledger = FindingLedger()
        assert ledger.tail_hash == GENESIS

    def test_records_is_independent_copy(self):
        ledger = FindingLedger()
        ledger.append(_finding())
        r1 = ledger.records
        # records returns list(self._records) — a shallow copy.
        # Dicts inside are still the same objects, so modifying dict
        # contents affects the original.  The list itself is independent.
        import copy

        r1_shallow = list(r1)
        assert len(r1_shallow) == 1
        # Verify: changing the returned list doesn't affect internal state
        r1.pop()
        assert len(ledger.records) == 1  # internal is unchanged


# ===========================================================================
# FindingLedger — file-backed mode
# ===========================================================================


class TestFindingLedgerFileBacked:
    def test_file_append_writes_jsonl(self, tmp_path):
        path = tmp_path / "ledger.jsonl"
        ledger = FindingLedger(ledger_path=str(path))
        ledger.append(_finding("f-001"))
        assert path.exists()
        lines = path.read_text().strip().split("\n")
        assert len(lines) == 1
        record = json.loads(lines[0])
        assert record["finding_id"] == "f-001"

    def test_file_verify_matches_memory(self, tmp_path):
        path = tmp_path / "ledger.jsonl"
        ledger = FindingLedger(ledger_path=str(path))
        for i in range(3):
            ledger.append(_finding(f"f-{i:03d}"))
        assert ledger.verify_chain()

    def test_file_recover_restores_state(self, tmp_path):
        path = tmp_path / "ledger.jsonl"
        # Write to file via first ledger
        ledger1 = FindingLedger(ledger_path=str(path))
        ledger1.append(_finding("f-001"))
        ledger1.append(_finding("f-002"))
        tail1 = ledger1.tail_hash

        # Recover via second ledger
        ledger2 = FindingLedger(ledger_path=str(path))
        assert ledger2.tail_hash == tail1
        assert len(ledger2.records) == 2

    def test_file_recover_empty_file_is_ok(self, tmp_path):
        path = tmp_path / "empty.jsonl"
        path.write_text("")
        ledger = FindingLedger(ledger_path=str(path))
        assert ledger.tail_hash == GENESIS
        assert len(ledger.records) == 0

    def test_file_recover_empty_lines_skipped(self, tmp_path):
        path = tmp_path / "ledger.jsonl"
        # Pre-populate with empty lines between records
        path.write_text(
            json.dumps({"hash": GENESIS, "finding_id": "f-000"})
            + "\n\n"
            + json.dumps({"hash": "abc123", "finding_id": "f-001"})
            + "\n"
        )
        ledger = FindingLedger(ledger_path=str(path))
        assert len(ledger.records) == 2

    def test_file_tamper_detected(self, tmp_path):
        path = tmp_path / "ledger.jsonl"
        ledger = FindingLedger(ledger_path=str(path))
        ledger.append(_finding("f-001"))
        # Tamper the file directly
        path.write_text(path.read_text().replace("f-001", "hacked"))
        assert not ledger.verify_chain()

    def test_file_tamper_detected_on_recover(self, tmp_path):
        path = tmp_path / "ledger.jsonl"
        ledger = FindingLedger(ledger_path=str(path))
        ledger.append(_finding("f-001"))
        # Tamper
        path.write_text(path.read_text().replace("f-001", "hacked"))
        # Recover (no verify needed, just check records)
        ledger2 = FindingLedger(ledger_path=str(path))
        assert not ledger2.verify_chain()

    def test_file_corrupt_json_verify_fails(self, tmp_path):
        path = tmp_path / "ledger.jsonl"
        path.write_text("not valid json\n")
        # _recover_from_file raises on corrupt JSON.
        # Test via verify_file directly by creating a ledger without
        # that path first, then pointing it at the corrupt file.
        ledger = FindingLedger()
        ledger._path = str(path)
        assert not ledger._verify_file()

    def test_verify_file_with_missing_keys(self, tmp_path):
        """_verify_file handles records with incomplete keys."""
        path = tmp_path / "ledger.jsonl"
        # Write a record with all required keys but empty-ish
        path.write_text(
            json.dumps(
                {
                    "prev_hash": GENESIS,
                    "hash": "abc123",
                    "finding_id": "",
                    "tier": "",
                    "source_ref": "",
                    "sink_ref": "",
                    "evidence": {},
                    "data_class": None,
                    "contract_id": None,
                }
            )
            + "\n"
        )
        ledger = FindingLedger(ledger_path=str(path))
        # The hash won't match because our reconstruction uses proper
        # defaults and the hash was computed differently
        assert not ledger.verify_chain()

    def test_verify_file_multiple_records(self, tmp_path):
        path = tmp_path / "ledger.jsonl"
        ledger = FindingLedger(ledger_path=str(path))
        for i in range(5):
            ledger.append(_finding(f"f-{i:03d}"))
        assert ledger.verify_chain()
        assert len(ledger.records) == 5

    def test_append_deterministic_across_file_and_memory(self):
        """File-backed and in-memory ledgers produce same chain hashes."""
        m = FindingLedger()
        import tempfile

        with tempfile.NamedTemporaryFile(mode="w", suffix=".jsonl", delete=False) as tf:
            fpath = tf.name
        try:
            f = FindingLedger(ledger_path=fpath)
            for ledger in (m, f):
                ledger.append(_finding("f-001"))
                ledger.append(_finding("f-002"))
            assert m.tail_hash == f.tail_hash
        finally:
            os.unlink(fpath)


# ===========================================================================
# FindingLedger — edge cases
# ===========================================================================


class TestFindingLedgerEdgeCases:
    def test_append_multiple_tiers(self):
        ledger = FindingLedger()
        ledger.append(_finding("f-c", Tier.CONFIRMED))
        ledger.append(_finding("f-p", Tier.POSSIBLE))
        ledger.append(_finding("f-v", Tier.CONTRACT_VIOLATION))
        assert ledger.verify_chain()

    def test_append_with_all_evidence_fields(self):
        ledger = FindingLedger()
        f = Finding(
            finding_id="f-rich",
            tier=Tier.CONFIRMED,
            source_ref="src",
            sink_ref="snk",
            evidence={
                "taint_commitment": "abc",
                "provenance_path": ["src", "mid", "snk"],
                "sink_destination": "https://evil.com",
                "birth_method": "declared-path",
            },
            severity=8,
            data_class="taint-leak",
            contract_id=None,
        )
        ledger.append(f)
        assert ledger.verify_chain()

    def test_empty_file_nonexistent_ok(self):
        """Ledger treats missing file as empty (no recovery)."""
        ledger = FindingLedger(ledger_path="/tmp/no-such-file-xyz123")
        assert ledger.tail_hash == GENESIS
        assert len(ledger.records) == 0


# ===========================================================================
# QadarSession — composition tests
# ===========================================================================


class TestQadarSession:
    def test_observe_runs_both_pillars(self):
        """Session observe runs TaintEngine + MonitorSet."""
        engine = _engine()
        monitors = MonitorSet()
        session = QadarSession(
            taint_engine=engine,
            monitor_set=monitors,
            run_id=RUN_ID,
            run_salt=RUN_SALT,
        )
        # Payment without auth = C1 violation
        findings = session.observe(_ev("ev-1", "payment.charge", {"amount": 100}))
        # At minimum: C1 contract violation (smtp.sendmail might also fire)
        assert len(findings) >= 1
        c1 = [f for f in findings if f.contract_id == "C1"]
        assert len(c1) >= 1

    def test_observe_none_returns_empty(self):
        session = QadarSession(
            taint_engine=_engine(),
            monitor_set=MonitorSet(),
            run_id=RUN_ID,
            run_salt=RUN_SALT,
        )
        assert session.observe(None) == []

    def test_observe_produces_proofs(self):
        session = QadarSession(
            taint_engine=_engine(),
            monitor_set=MonitorSet(),
            run_id=RUN_ID,
            run_salt=RUN_SALT,
        )
        session.observe(_ev("ev-1", "payment.charge", {"amount": 100}))
        assert len(session.proofs) == len(session.findings)
        assert len(session.proofs) >= 1

    def test_verify_chain_after_observe(self):
        session = QadarSession(
            taint_engine=_engine(),
            monitor_set=MonitorSet(),
            run_id=RUN_ID,
            run_salt=RUN_SALT,
        )
        session.observe(_ev("ev-1", "payment.charge", {"amount": 100}))
        assert session.verify_chain()

    def test_multiple_events_accumulate(self):
        session = QadarSession(
            taint_engine=_engine(),
            monitor_set=MonitorSet(),
            run_id=RUN_ID,
            run_salt=RUN_SALT,
        )
        n1 = len(session.findings)
        session.observe(_ev("ev-1", "payment.charge", {"amount": 100}))
        n2 = len(session.findings)
        session.observe(_ev("ev-2", "payment.charge", {"amount": 200}))
        n3 = len(session.findings)
        assert n2 > n1
        assert n3 > n2

    def test_tail_hash_changes_after_observe(self):
        session = QadarSession(
            taint_engine=_engine(),
            monitor_set=MonitorSet(),
            run_id=RUN_ID,
            run_salt=RUN_SALT,
        )
        h0 = session.tail_hash
        session.observe(_ev("ev-1", "payment.charge", {"amount": 100}))
        h1 = session.tail_hash
        assert h1 != h0

    def test_file_backed_session(self, tmp_path):
        path = tmp_path / "session.jsonl"
        engine = _engine()
        session = QadarSession(
            taint_engine=engine,
            monitor_set=MonitorSet(),
            run_id=RUN_ID,
            run_salt=RUN_SALT,
            ledger_path=str(path),
        )
        session.observe(_ev("ev-1", "payment.charge", {"amount": 100}))
        assert path.exists()
        assert session.verify_chain()

    def test_file_backed_session_deterministic(self, tmp_path):
        """Two sessions with same events → same tail hash."""
        path1 = tmp_path / "s1.jsonl"
        path2 = tmp_path / "s2.jsonl"

        for path in (path1, path2):
            session = QadarSession(
                taint_engine=_engine(),
                monitor_set=MonitorSet(),
                run_id=RUN_ID,
                run_salt=RUN_SALT,
                ledger_path=str(path),
            )
            session.observe(_ev("ev-1", "payment.charge", {"amount": 100}))
            session.observe(_ev("ev-2", "payment.refund", {"amount": 50}))

        s1 = QadarSession(
            taint_engine=_engine(),
            monitor_set=MonitorSet(),
            run_id=RUN_ID,
            run_salt=RUN_SALT,
            ledger_path=str(path1),
        )
        s2 = QadarSession(
            taint_engine=_engine(),
            monitor_set=MonitorSet(),
            run_id=RUN_ID,
            run_salt=RUN_SALT,
            ledger_path=str(path2),
        )
        # Re-read to verify tail hash matches
        assert s1.tail_hash == s2.tail_hash

    def test_file_backed_session_survives_recovery(self, tmp_path):
        path = tmp_path / "recover.jsonl"
        # First session writes data
        s1 = QadarSession(
            taint_engine=_engine(),
            monitor_set=MonitorSet(),
            run_id=RUN_ID,
            run_salt=RUN_SALT,
            ledger_path=str(path),
        )
        s1.observe(_ev("ev-1", "payment.charge", {"amount": 100}))
        tail1 = s1.tail_hash

        # Second session recovers ledger state (tail hash matches)
        # Note: _findings list is NOT restored from file — only ledger state
        s2 = QadarSession(
            taint_engine=_engine(),
            monitor_set=MonitorSet(),
            run_id=RUN_ID,
            run_salt=RUN_SALT,
            ledger_path=str(path),
        )
        assert s2.tail_hash == tail1, f"tail hash must survive recovery: {s2.tail_hash} != {tail1}"
        assert s2.verify_chain()
