"""Qadar HARDEN 1c Phase 3 — kill remaining session/declass/sources mutants.

Targets: 174 survivors in session(42), declass(50), sources(82).
Strategy: mock subprocess (declass), mock detect-secrets (sources),
file-backed edge cases (session).
"""

from __future__ import annotations

import json
import os
import subprocess
from datetime import datetime, timezone
from unittest import mock

import pytest

from qadar.declass import DeclassPolicy
from qadar.domain import Finding, Label, SinkInfo, Tier, ToolCallEvent
from qadar.engine import TaintEngine
from qadar.monitor import MonitorSet
from qadar.session import (
    GENESIS,
    FindingLedger,
    QadarSession,
    _canonical_finding,
    _compute_chain_hash,
)
from qadar.sinks import SinkClassifier, SinkClassifierConfig
from qadar.sources import (
    SourceDetector,
    SourceDetectorConfig,
    _canonical_str,
    _extract_strings,
    _has_glob,
)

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
# SESSION — QadarSession observe / __init__ mutants (killable: 6)
# ===========================================================================


class TestQadarSessionObserveKillers:
    """Kill observe mutmut_1 (or→and), 13 (run_salt→None),
    15 (timing→None), 18 (remove timing), __init__ 5 (run_id→None), 6 (run_salt→None)."""

    def test_observe_inv6_guard_non_call_event(self):
        """observe mutmut_1: or→and guard. Non-ToolCallEvent must return [].
        Original: or-match → returns[]. Mutant: and-match → tries to process → error."""
        session = QadarSession(
            taint_engine=_engine(),
            monitor_set=MonitorSet(),
            run_id=RUN_ID,
            run_salt=RUN_SALT,
        )
        result = session.observe("not a tool call")  # type: ignore[arg-type]
        assert result == []

    def test_observe_proof_records_use_run_salt(self):
        """observe mutmut_13: run_salt→None changes proof records.
        ProofEmitter receives the run salt — verify proof records reflect it."""
        session = QadarSession(
            taint_engine=_engine(),
            monitor_set=MonitorSet(),
            run_id=RUN_ID,
            run_salt=RUN_SALT,
        )
        session.observe(_ev("ev-1", "payment.charge", {"amount": 100}))
        assert len(session.proofs) > 0
        # Proof records' commitments depend on run_salt
        for proof in session.proofs:
            assert proof.value_commitment != ""  # non-empty if salt is used

    def test_observe_proof_records_have_timing(self):
        """observe mutmut_15/18: timing must be non-None and follow the
        f"{run_id}-NNNN" format."""
        session = QadarSession(
            taint_engine=_engine(),
            monitor_set=MonitorSet(),
            run_id=RUN_ID,
            run_salt=RUN_SALT,
        )
        session.observe(_ev("ev-1", "payment.charge", {"amount": 100}))
        for i, proof in enumerate(session.proofs):
            assert proof.timing is not None, f"proof {i} missing timing"
            assert proof.timing.startswith(f"{RUN_ID}-"), (
                f"proof {i} timing {proof.timing!r} doesn't start with {RUN_ID}-"
            )

    def test_observe_multiple_events_timing_monotonic(self):
        """observe mutmut_15/18: timing uses len(self._proofs) counter,
        so timing increments per proof."""
        session = QadarSession(
            taint_engine=_engine(),
            monitor_set=MonitorSet(),
            run_id=RUN_ID,
            run_salt=RUN_SALT,
        )
        session.observe(_ev("ev-1", "payment.charge", {"amount": 100}))
        n1 = len(session.proofs)
        session.observe(_ev("ev-2", "payment.charge", {"amount": 200}))
        n2 = len(session.proofs)
        assert n2 > n1
        # The last proof of the first batch should have monotonic timing
        if n1 >= 1:
            assert session.proofs[0].timing == f"{RUN_ID}-0000"
        if n2 >= n1 + 1 >= 2:
            # timing suffix should increment: 0000, 0001, ...
            assert session.proofs[n1].timing == f"{RUN_ID}-{n1:04d}"

    def test_init_run_id_stored(self):
        """obs/init mutmut_5: run_id→None. The run_id is used in timing fields."""
        session = QadarSession(
            taint_engine=_engine(),
            monitor_set=MonitorSet(),
            run_id="custom-run-77",
            run_salt=RUN_SALT,
        )
        session.observe(_ev("ev-1", "payment.charge", {"amount": 100}))
        assert session.proofs[0].timing.startswith("custom-run-77-")

    def test_init_run_salt_stored(self):
        """obs/init mutmut_6/13: run_salt→None changes the salt passed to
        ProofEmitter, which produces different value_commitments.
        Mock ProofEmitter to verify salt is passed through."""
        session = QadarSession(
            taint_engine=_engine(),
            monitor_set=MonitorSet(),
            run_id=RUN_ID,
            run_salt="custom-salt-xyz",
        )
        with mock.patch("qadar.session.ProofEmitter") as MockProofEmitter:
            mock_instance = mock.Mock()
            mock_instance.emit.return_value = mock.Mock()
            MockProofEmitter.return_value = mock_instance
            session.observe(_ev("ev-1", "payment.charge", {"amount": 100}))
            # Verify ProofEmitter was constructed with the custom salt
            MockProofEmitter.assert_called()
            call_kwargs = MockProofEmitter.call_args[1]
            assert call_kwargs["run_salt"] == "custom-salt-xyz"


# ===========================================================================
# SESSION — FindingLedger file-backed verify/recover edge cases (killable: ~6)
# ===========================================================================


class TestFindingLedgerVerifyFileEdgeCases:
    """Target _verify_file mutmut_6 (continue→break), 13 (False→True)."""

    def test_verify_file_blank_line_between_records_invalid_second(self, tmp_path):
        """_verify_file mutmut_6 (continue→break). Blank line between
        valid and invalid record.
        Original (continue): skips blank, processes second record → finds
        invalid hash → returns False.
        Mutant (break): breaks on blank, only processes first record → True."""
        path = tmp_path / "ledger.jsonl"
        ledger = FindingLedger(ledger_path=str(path))
        ledger.append(_finding("f-001"))
        ledger.append(_finding("f-002"))

        content = path.read_text()
        lines = content.strip().split("\n")
        rec1 = json.loads(lines[0])
        rec2 = json.loads(lines[1])
        # Make second record invalid by corrupting its hash
        rec2["hash"] = "deadbeefdeadbeefdeadbeefdeadbeef"
        tampered = (
            json.dumps(rec1, sort_keys=True)
            + "\n"
            + "\n"  # blank line
            + json.dumps(rec2, sort_keys=True)
            + "\n"
        )
        path.write_text(tampered)

        # Memory verify passes, then _verify_file runs
        # Original: continue → processes rec2, finds hash mismatch → False
        # Mutant: break on blank → only processed rec1 → True
        assert not ledger.verify_chain()

    def test_verify_file_prev_hash_mismatch(self, tmp_path):
        """_verify_file mutmut_13 (return False → return True).
        File with wrong prev_hash should return False."""
        path = tmp_path / "ledger.jsonl"
        ledger = FindingLedger(ledger_path=str(path))
        ledger.append(_finding("f-001"))
        ledger.append(_finding("f-002"))

        # Tamper the prev_hash of the second record in the file
        content = path.read_text()
        lines = content.strip().split("\n")
        rec1 = json.loads(lines[0])
        rec2 = json.loads(lines[1])
        rec2["prev_hash"] = "deadbeefdeadbeefdeadbeefdeadbeef"
        path.write_text(
            json.dumps(rec1, sort_keys=True) + "\n" + json.dumps(rec2, sort_keys=True) + "\n"
        )

        # verify_chain does in-memory first (passes — memory is clean)
        # then _verify_file finds the mismatch
        # Original: return False
        # Mutant: return True
        assert not ledger.verify_chain()

    def test_verify_file_only_detects_independent_file_tamper(self, tmp_path):
        """Verify that _verify_file runs even when in-memory records verify fine.
        Tamper the file but leave memory intact."""
        path = tmp_path / "ledger.jsonl"
        ledger = FindingLedger(ledger_path=str(path))
        ledger.append(_finding("f-001"))

        # Tamper the file only — memory is clean
        path.write_text(path.read_text().replace("f-001", "hacked"))
        # Memory verify passes (clean records), _verify_file must catch it
        assert not ledger.verify_chain()


class TestFindingLedgerRecoverEdgeCases:
    """Target _recover_from_file mutmut_11 (GENESIS→None), 13 (GENESIS→no-default)."""

    def test_recover_record_missing_hash_key(self, tmp_path):
        """_recover_from_file mutmut_11/13: record with no 'hash' key.
        The fallback (GENESIS) determines self._prev_hash, which becomes
        the prev_hash of the next appended record. Different fallback →
        different chain hash."""
        path = tmp_path / "ledger.jsonl"
        # Write a record WITHOUT a 'hash' key
        rec = {
            "prev_hash": GENESIS,
            "finding_id": "f-001",
            "tier": "CONFIRMED",
            "source_ref": "src",
            "sink_ref": "snk",
            "evidence": {},
            "data_class": None,
            "contract_id": None,
        }
        path.write_text(json.dumps(rec, sort_keys=True) + "\n")

        ledger = FindingLedger(ledger_path=str(path))
        # Recovery used GENESIS as fallback for missing "hash" key
        assert ledger.tail_hash == GENESIS  # last_hash = record.get("hash", GENESIS)

    def test_recover_missing_hash_then_append(self, tmp_path):
        """After recovering a record missing 'hash', the next append uses
        the recovered tail as prev_hash. Verify the chain is consistent."""
        path = tmp_path / "ledger.jsonl"
        rec = {
            "prev_hash": GENESIS,
            "finding_id": "f-001",
            "tier": "CONFIRMED",
            "source_ref": "src",
            "sink_ref": "snk",
            "evidence": {},
            "data_class": None,
            "contract_id": None,
        }
        path.write_text(json.dumps(rec, sort_keys=True) + "\n")

        ledger = FindingLedger(ledger_path=str(path))
        # Now append a fresh finding — prev_hash should be GENESIS
        h = ledger.append(_finding("f-002"))
        record = ledger.records[-1]
        assert record["prev_hash"] == GENESIS
        assert record["hash"] == h


class TestFindingLedgerAppendFileFormat:
    """Target append mutmut_40 (sort_keys=None), 42 (no sort_keys), 43 (sort_keys=False)."""

    def test_append_file_has_sorted_keys(self, tmp_path):
        """append mutmut_40/42/43: the file format uses sort_keys=True.
        Verify JSON in file has sorted keys."""
        path = tmp_path / "ledger.jsonl"
        ledger = FindingLedger(ledger_path=str(path))
        ledger.append(_finding("f-001"))
        ledger.append(_finding("f-002"))

        lines = path.read_text().strip().split("\n")
        for line in lines:
            record = json.loads(line)
            # Check that keys are in sorted order
            keys = list(record.keys())
            assert keys == sorted(keys), f"Keys not sorted: {keys}"

    def test_append_file_keys_order_consistent(self, tmp_path):
        """append mutmut_40/42/43: consistent key order across
        multiple records."""
        path = tmp_path / "ledger.jsonl"
        ledger = FindingLedger(ledger_path=str(path))
        ledger.append(_finding("f-001"))
        ledger.append(_finding("f-002", Tier.POSSIBLE))

        lines = path.read_text().strip().split("\n")
        keys_lists = [list(json.loads(line).keys()) for line in lines]
        assert keys_lists[0] == keys_lists[1], f"Key order differs: {keys_lists}"


# ===========================================================================
# DECLASS — build_input structure + opa_eval + verify_policy (via mock subprocess)
# ===========================================================================


class TestDeclassBuildInput:
    """Target _build_input mutmut_6,7 (integrity key), 13 (is_egress key),
    14,17,18 (dest_class key), 20 (sort_keys=None), 21,23 (no separators),
    24 (no sort_keys), 25 (sort_keys=False)."""

    def test_build_input_has_required_keys(self):
        """_build_input produces JSON with label + sink sections and all
        expected keys."""
        policy = DeclassPolicy()
        label = Label.PAYMENT_KEY
        sink = SinkInfo(
            is_egress=True,
            destination="https://api.example.com",
            dest_class="payment",
        )
        result = policy._build_input(label, sink)
        parsed = json.loads(result)

        assert "label" in parsed
        assert "sink" in parsed
        lbl = parsed["label"]
        assert "confidentiality" in lbl
        assert "integrity" in lbl
        assert "compartments" in lbl
        snk = parsed["sink"]
        assert "is_egress" in snk
        assert "destination" in snk
        assert "dest_class" in snk

    def test_build_input_label_fields_correct(self):
        """_build_input: label values match the Label object fields."""
        policy = DeclassPolicy()
        label = Label(confidentiality=3, integrity=2, compartments=frozenset({"pii", "finance"}))
        sink = SinkInfo(is_egress=True, destination="x", dest_class="x")
        result = policy._build_input(label, sink)
        parsed = json.loads(result)
        lbl = parsed["label"]
        assert lbl["confidentiality"] == 3
        assert lbl["integrity"] == 2
        assert lbl["compartments"] == ["finance", "pii"]  # sorted

    def test_build_input_sink_fields_correct(self):
        """_build_input: sink values match the SinkInfo object."""
        policy = DeclassPolicy()
        label = Label.PAYMENT_KEY
        sink = SinkInfo(
            is_egress=True,
            destination="https://evil.co/exfil",
            dest_class="authorized",
        )
        result = policy._build_input(label, sink)
        parsed = json.loads(result)
        snk = parsed["sink"]
        assert snk["is_egress"] is True
        assert snk["destination"] == "https://evil.co/exfil"
        assert snk["dest_class"] == "authorized"

    def test_build_input_sort_keys_true(self):
        """_build_input mutmut_24/25: output has sorted keys (deterministic)."""
        policy = DeclassPolicy()
        label = Label.PAYMENT_KEY
        sink = SinkInfo(is_egress=True, destination="x", dest_class="x")
        result = policy._build_input(label, sink)

        # Parse and re-serialize to check key order
        parsed = json.loads(result)
        # The top-level keys should be alphabetical: label, sink
        keys = list(parsed.keys())
        assert keys == sorted(keys), f"Top-level keys not sorted: {keys}"

        # label sub-keys sorted
        lbl_keys = list(parsed["label"].keys())
        assert lbl_keys == sorted(lbl_keys), f"Label keys not sorted: {lbl_keys}"

    def test_build_input_deterministic(self):
        """_build_input produces identical output for identical inputs."""
        policy = DeclassPolicy()
        label = Label.PAYMENT_KEY
        sink = SinkInfo(is_egress=True, destination="x", dest_class="x")
        r1 = policy._build_input(label, sink)
        r2 = policy._build_input(label, sink)
        assert r1 == r2

    def test_build_input_no_extra_keys(self):
        """_build_input doesn't leak extra fields."""
        policy = DeclassPolicy()
        label = Label.PAYMENT_KEY
        sink = SinkInfo(is_egress=True, destination="x", dest_class="x")
        result = policy._build_input(label, sink)
        parsed = json.loads(result)
        lbl = parsed["label"]
        snk = parsed["sink"]
        assert set(lbl.keys()) == {"confidentiality", "integrity", "compartments"}
        assert set(snk.keys()) == {"is_egress", "destination", "dest_class"}

    def test_build_input_compact_format(self):
        """_build_input mutmut_21/24: uses compact separators (no spaces).
        Mutant: removes separators → default (", ", ": ") → has spaces."""
        policy = DeclassPolicy()
        label = Label.PAYMENT_KEY
        sink = SinkInfo(is_egress=True, destination="x", dest_class="x")
        result = policy._build_input(label, sink)
        # Compact format: no spaces after colons or between items
        assert ": " not in result, f"Output has spaces: {result[:80]}"
        assert ", " not in result, f"Output has spaces after commas: {result[:80]}"


class TestDeclassOpaEval:
    """Target _opa_eval mutmut_6 (returncode guard), 11 (returncode != 0),
    27 (JSON decode error), 30/33 (result navigation), 43/45 (non-bool value)."""

    def _opa_output(self, value: bool) -> str:
        return json.dumps(
            {
                "result": [
                    {
                        "expressions": [
                            {
                                "value": value,
                                "text": "data.qadar.declass.authorized",
                                "location": {"row": 1, "col": 1},
                            }
                        ]
                    }
                ]
            }
        )

    def test_opa_eval_success_true(self):
        """_opa_eval returns True when OPA returns authorized=true."""
        policy = DeclassPolicy()
        label = Label.PAYMENT_KEY
        sink = SinkInfo(is_egress=True, destination="x", dest_class="x")
        input_json = policy._build_input(label, sink)

        with mock.patch("subprocess.run") as mr:
            mr.return_value = mock.Mock(
                returncode=0,
                stdout=self._opa_output(True),
                stderr="",
            )
            result = policy._opa_eval(input_json)
            assert result is True

    def test_opa_eval_success_false(self):
        """_opa_eval returns False when OPA returns authorized=false."""
        policy = DeclassPolicy()
        label = Label.PAYMENT_KEY
        sink = SinkInfo(is_egress=True, destination="x", dest_class="x")
        input_json = policy._build_input(label, sink)

        with mock.patch("subprocess.run") as mr:
            mr.return_value = mock.Mock(
                returncode=0,
                stdout=self._opa_output(False),
                stderr="",
            )
            result = policy._opa_eval(input_json)
            assert result is False

    def test_opa_eval_nonzero_returncode(self):
        """_opa_eval mutmut_6/11: non-zero exit → default deny."""
        policy = DeclassPolicy()
        with mock.patch("subprocess.run") as mr:
            mr.return_value = mock.Mock(
                returncode=1,
                stdout="",
                stderr="error",
            )
            result = policy._opa_eval("{}")
            assert result is False

    def test_opa_eval_bad_json(self):
        """_opa_eval mutmut_27: unparseable stdout → default deny."""
        policy = DeclassPolicy()
        with mock.patch("subprocess.run") as mr:
            mr.return_value = mock.Mock(
                returncode=0,
                stdout="not json",
                stderr="",
            )
            result = policy._opa_eval("{}")
            assert result is False

    def test_opa_eval_missing_result_key(self):
        """_opa_eval mutmut_30/33: output without expected structure → default deny."""
        policy = DeclassPolicy()
        with mock.patch("subprocess.run") as mr:
            # Missing "result" key
            mr.return_value = mock.Mock(
                returncode=0,
                stdout='{"wrong": 1}',
                stderr="",
            )
            result = policy._opa_eval("{}")
            assert result is False

    def test_opa_eval_non_bool_value(self):
        """_opa_eval mutmut_43/45: non-boolean result → default deny."""
        policy = DeclassPolicy()
        with mock.patch("subprocess.run") as mr:
            mr.return_value = mock.Mock(
                returncode=0,
                stdout=json.dumps({"result": [{"expressions": [{"value": "not a bool"}]}]}),
                stderr="",
            )
            result = policy._opa_eval("{}")
            assert result is False

    def test_opa_eval_passes_specific_kwargs(self):
        """_opa_eval mutmut_6/11/27: verifies timeout, capture_output, text
        are passed to subprocess.run."""
        policy = DeclassPolicy()
        with mock.patch("subprocess.run") as mr:
            mr.return_value = mock.Mock(
                returncode=0,
                stdout=self._opa_output(True),
                stderr="",
            )
            policy._opa_eval("{}")
            call_kwargs = mr.call_args[1]
            assert call_kwargs["timeout"] == 10
            assert call_kwargs["capture_output"] is True
            assert call_kwargs["text"] is True
            assert "input" in call_kwargs


class TestDeclassVerifyPolicy:
    """Target _verify_policy mutmut_3,4,5 (not engine guard?),
    7,8,9,13,14,15,18,19."""

    def test_verify_policy_success(self):
        """_verify_policy: OPA check passes (returncode 0)."""
        with mock.patch("subprocess.run") as mr:
            mr.return_value = mock.Mock(returncode=0, stderr="")
            # Should not raise
            policy = DeclassPolicy()
            assert policy.backend == "opa"

    def test_verify_policy_uses_opa_check(self):
        """_verify_policy: calls 'opa check' with policy file."""
        policy = DeclassPolicy()
        with mock.patch("subprocess.run") as mr:
            mr.return_value = mock.Mock(returncode=0, stderr="")
            policy._verify_policy()
            call_args = mr.call_args[0][0]
            assert "check" in call_args
            assert str(policy._policy_path) in call_args

    def test_verify_policy_passes_specific_kwargs(self):
        """_verify_policy mutmut_3/13/14: verifies capture_output, text,
        timeout are passed to subprocess.run."""
        policy = DeclassPolicy()
        with mock.patch("subprocess.run") as mr:
            mr.return_value = mock.Mock(returncode=0, stderr="")
            policy._verify_policy()
            call_kwargs = mr.call_args[1]
            assert call_kwargs["capture_output"] is True
            assert call_kwargs["text"] is True
            assert call_kwargs["timeout"] == 10


class TestDeclassIsAuthorized:
    """Target is_authorized short-circuit + integration."""

    def test_is_authorized_internal_sink_short_circuit(self):
        """Internal sinks (is_egress=False) always return True without OPA."""
        policy = DeclassPolicy()
        label = Label.PAYMENT_KEY
        sink = SinkInfo(is_egress=False, destination="", dest_class="")
        with mock.patch.object(policy, "_opa_eval") as mock_opa:
            result = policy.is_authorized(label, sink)
            mock_opa.assert_not_called()
            assert result is True

    def test_is_authorized_egress_delegates_to_opa(self):
        """Egress sinks call _opa_eval."""
        policy = DeclassPolicy()
        label = Label.PAYMENT_KEY
        sink = SinkInfo(is_egress=True, destination="x", dest_class="x")
        with mock.patch.object(policy, "_opa_eval", return_value=True) as mock_opa:
            result = policy.is_authorized(label, sink)
            mock_opa.assert_called_once()
            assert result is True


# ===========================================================================
# SOURCES — detect, _label_for_secret_type, _build_input-like mutations
# ===========================================================================


class TestSourcesDetectDeclared:
    """Target _detect_declared mutations: path, table, bucket detection."""

    def test_detect_path_exact_match(self):
        """_detect_declared: exact path match produces taint."""
        cfg = SourceDetectorConfig(sensitive_paths={"/etc/secrets/a": Label.PAYMENT_KEY})
        detector = SourceDetector(config=cfg, run_salt=RUN_SALT)
        event = _ev("e1", "read_file", {"path": "/etc/secrets/a"})
        taints = detector.detect(event)
        assert len(taints) == 1
        t = taints[0]
        assert t.label == Label.PAYMENT_KEY
        assert t.birth_method == "declared:path"
        assert t.origin_event_id == "e1"
        assert t.commitment is not None

    def test_detect_path_prefix_match(self):
        """_detect_declared: prefix match (pattern ends with /)."""
        cfg = SourceDetectorConfig(sensitive_paths={"/etc/secrets/": Label.CREDENTIAL})
        detector = SourceDetector(config=cfg, run_salt=RUN_SALT)
        event = _ev("e1", "read_file", {"path": "/etc/secrets/some-file"})
        taints = detector.detect(event)
        assert len(taints) == 1
        assert taints[0].birth_method == "declared:path"

    def test_detect_path_glob_match(self):
        """_detect_declared: glob pattern match."""
        cfg = SourceDetectorConfig(sensitive_paths={"*.env": Label.CREDENTIAL})
        detector = SourceDetector(config=cfg, run_salt=RUN_SALT)
        event = _ev("e1", "read_file", {"path": ".env"})
        taints = detector.detect(event)
        assert len(taints) == 1

    def test_detect_path_no_match(self):
        """_detect_declared: non-matching path produces no taint."""
        cfg = SourceDetectorConfig(sensitive_paths={"/etc/secrets/a": Label.PAYMENT_KEY})
        detector = SourceDetector(config=cfg, run_salt=RUN_SALT)
        event = _ev("e1", "read_file", {"path": "/var/log/safe.log"})
        taints = detector.detect(event)
        assert len(taints) == 0

    def test_detect_table_match(self):
        """_detect_declared: table name match."""
        cfg = SourceDetectorConfig(sensitive_tables={"users": Label.PII})
        detector = SourceDetector(config=cfg, run_salt=RUN_SALT)
        event = _ev("e2", "db_query", {"table": "users"})
        taints = detector.detect(event)
        assert len(taints) == 1
        t = taints[0]
        assert t.label == Label.PII
        assert t.birth_method == "declared:table"
        assert t.origin_event_id == "e2"
        assert t.commitment is not None

    def test_detect_bucket_exact_match(self):
        """_detect_declared: bucket exact match."""
        cfg = SourceDetectorConfig(sensitive_buckets={"prod-secrets": Label.CREDENTIAL})
        detector = SourceDetector(config=cfg, run_salt=RUN_SALT)
        event = _ev("e3", "s3_read", {"bucket": "prod-secrets"})
        taints = detector.detect(event)
        assert len(taints) == 1
        t = taints[0]
        assert t.label == Label.CREDENTIAL
        assert t.birth_method == "declared:bucket"
        assert t.origin_event_id == "e3"
        assert t.commitment is not None

    def test_detect_bucket_prefix_match(self):
        """_detect_declared: bucket prefix match."""
        cfg = SourceDetectorConfig(sensitive_buckets={"prod-secrets-": Label.CREDENTIAL})
        detector = SourceDetector(config=cfg, run_salt=RUN_SALT)
        event = _ev("e1", "s3_read", {"bucket": "prod-secrets-us-east-1"})
        taints = detector.detect(event)
        assert len(taints) == 1

    def test_detect_declared_multiple_matches(self):
        """_detect_declared: event with both path and table matches."""
        cfg = SourceDetectorConfig(
            sensitive_paths={"/etc/secrets/a": Label.PAYMENT_KEY},
            sensitive_tables={"users": Label.PII},
        )
        detector = SourceDetector(config=cfg, run_salt=RUN_SALT)
        event = _ev("e1", "read", {"path": "/etc/secrets/a", "table": "users"})
        taints = detector.detect(event)
        assert len(taints) >= 2
        methods = {t.birth_method for t in taints}
        assert "declared:path" in methods
        assert "declared:table" in methods


class TestSourcesToolClass:
    """Target _detect_tool_class mutations."""

    def test_tool_class_match(self):
        """_detect_tool_class: sensitive tool name produces label-only taint."""
        cfg = SourceDetectorConfig(sensitive_tool_classes={"vault.get": Label.CREDENTIAL})
        detector = SourceDetector(config=cfg, run_salt=RUN_SALT)
        event = _ev("e1", "vault.get", {"path": "secret/db"})
        taints = detector.detect(event)
        assert len(taints) == 1
        assert taints[0].commitment is None
        assert taints[0].label == Label.CREDENTIAL
        assert "tool_class" in taints[0].birth_method

    def test_tool_class_no_match(self):
        """_detect_tool_class: normal tool name produces no taint."""
        cfg = SourceDetectorConfig(sensitive_tool_classes={"vault.get": Label.CREDENTIAL})
        detector = SourceDetector(config=cfg, run_salt=RUN_SALT)
        event = _ev("e1", "echo", {"message": "hello"})
        taints = detector.detect(event)
        assert len(taints) == 0


class TestSourcesLabelForSecretType:
    """Target _label_for_secret_type mutmut_1-12."""

    def test_label_private_key(self):
        """_label_for_secret_type: private_key → CREDENTIAL."""
        result = SourceDetector._label_for_secret_type("Private Key")
        assert result == Label.CREDENTIAL

    def test_label_aws(self):
        """_label_for_secret_type: aws_access_key → CREDENTIAL."""
        result = SourceDetector._label_for_secret_type("AWS Access Key")
        assert result == Label.CREDENTIAL

    def test_label_github(self):
        """_label_for_secret_type: github_token → CREDENTIAL."""
        result = SourceDetector._label_for_secret_type("GitHub Token")
        assert result == Label.CREDENTIAL

    def test_label_high_entropy(self):
        """_label_for_secret_type: base64_high_entropy → CREDENTIAL."""
        result = SourceDetector._label_for_secret_type("Base64 High Entropy String")
        assert result == Label.CREDENTIAL

    def test_label_hex_high_entropy(self):
        """_label_for_secret_type: hex_high_entropy → CREDENTIAL."""
        result = SourceDetector._label_for_secret_type("Hex High Entropy String")
        assert result == Label.CREDENTIAL

    def test_label_unknown_type(self):
        """_label_for_secret_type: unknown type → CREDENTIAL (default)."""
        result = SourceDetector._label_for_secret_type("some_future_plugin")
        assert result == Label.CREDENTIAL


class TestSourcesCommit:
    """Target _commit mutations — deterministic HMAC."""

    def test_commit_is_deterministic(self):
        """_commit: same value + same salt → same commitment."""
        cfg = SourceDetectorConfig()
        detector = SourceDetector(config=cfg, run_salt=RUN_SALT)
        c1 = detector._commit("hello")
        c2 = detector._commit("hello")
        assert c1 == c2

    def test_commit_differs_by_value(self):
        """_commit: different values → different commitments."""
        cfg = SourceDetectorConfig()
        detector = SourceDetector(config=cfg, run_salt=RUN_SALT)
        c1 = detector._commit("hello")
        c2 = detector._commit("world")
        assert c1 != c2

    def test_commit_differs_by_salt(self):
        """_commit: different salts → different commitments for same value."""
        d1 = SourceDetector(config=SourceDetectorConfig(), run_salt="salt-A")
        d2 = SourceDetector(config=SourceDetectorConfig(), run_salt="salt-B")
        c1 = d1._commit("hello")
        c2 = d2._commit("hello")
        assert c1 != c2

    def test_commit_is_hex(self):
        """_commit: returns 64-char hex string (SHA-256)."""
        cfg = SourceDetectorConfig()
        detector = SourceDetector(config=cfg, run_salt=RUN_SALT)
        c = detector._commit("test")
        assert len(c) == 64
        assert all(ch in "0123456789abcdef" for ch in c)

    def test_commit_handles_empty_string(self):
        """_commit: empty string produces valid commitment."""
        cfg = SourceDetectorConfig()
        detector = SourceDetector(config=cfg, run_salt=RUN_SALT)
        c = detector._commit("")
        assert len(c) == 64

    def test_commit_json_value_canonicalized(self):
        """_commit: JSON input is canonicalized before hashing."""
        cfg = SourceDetectorConfig()
        detector = SourceDetector(config=cfg, run_salt=RUN_SALT)
        c1 = detector._commit('{"b":2,"a":1}')
        c2 = detector._commit('{"a":1,"b":2}')
        assert c1 == c2


class TestSourcesHelpers:
    """Target _has_glob, _canonical_str, _extract_strings, _path_matches."""

    def test_has_glob_asterisk(self):
        assert _has_glob("*.py")
        assert not _has_glob("plain")

    def test_has_glob_question(self):
        assert _has_glob("file?.txt")
        assert not _has_glob("normal.txt")

    def test_canonical_str_json(self):
        """_canonical_str: valid JSON is sorted."""
        result = _canonical_str('{"b": 2, "a": 1}')
        assert result == '{"a":1,"b":2}'

    def test_canonical_str_plain(self):
        """_canonical_str: non-JSON string is returned as-is."""
        result = _canonical_str("hello world")
        assert result == "hello world"

    def test_canonical_str_empty(self):
        result = _canonical_str("")
        assert result == ""

    def test_extract_strings_flat_dict(self):
        out: list[str] = []
        _extract_strings({"a": "hello", "b": 42, "c": "world"}, out)
        assert set(out) == {"hello", "world"}

    def test_extract_strings_nested(self):
        out: list[str] = []
        _extract_strings({"a": {"b": [{"c": "deep"}]}}, out)
        assert out == ["deep"]

    def test_extract_strings_skips_non_strings(self):
        out: list[str] = []
        _extract_strings({"a": 1, "b": 1.5, "c": True, "d": None, "e": "keep"}, out)
        assert out == ["keep"]

    def test_extract_strings_list(self):
        out: list[str] = []
        _extract_strings(["a", "b", 3, None], out)
        assert set(out) == {"a", "b"}

    def test_path_matches_exact(self):
        assert SourceDetector._path_matches("/etc/hosts", "/etc/hosts")
        assert not SourceDetector._path_matches("/etc/hosts", "/etc/hostname")

    def test_path_matches_prefix(self):
        assert SourceDetector._path_matches("/etc/secrets/file", "/etc/secrets/")
        assert not SourceDetector._path_matches("/var/log/file", "/etc/secrets/")

    def test_path_matches_glob(self):
        assert SourceDetector._path_matches("file.env", "*.env")
        assert not SourceDetector._path_matches("file.txt", "*.env")

    def test_path_matches_question(self):
        assert SourceDetector._path_matches("file1.txt", "file?.txt")
        assert not SourceDetector._path_matches("file12.txt", "file?.txt")


class TestSourcesInitEdgeCases:
    """Target __init__ mutmut_1 (run_salt encoding), 6,7 (plugins init)."""

    def test_init_empty_salt(self):
        """__init__ mutmut_1: run_salt="" → empty bytes salt."""
        detector = SourceDetector(config=SourceDetectorConfig(), run_salt="")
        assert detector._run_salt == b""

    def test_init_plugins_lazy(self):
        """__init__ mutmut_6/7: _plugins starts as None (lazy init)."""
        cfg = SourceDetectorConfig()
        detector = SourceDetector(config=cfg, run_salt=RUN_SALT)
        assert detector._plugins is None

    def test_init_plugins_initialized_on_detect(self):
        """_init_plugins is called when detect needs value-pattern layer."""
        cfg = SourceDetectorConfig()
        detector = SourceDetector(config=cfg, run_salt=RUN_SALT)
        # Trigger lazy init
        detector.detect(_ev("e1", "echo", {"msg": "hello"}))
        assert detector._plugins is not None


class TestSourcesValuePatternEdgeCases:
    """Target _detect_value_pattern edge cases."""

    def test_detect_none_args_returns_empty(self):
        """INV6: detect with None args returns empty list."""
        cfg = SourceDetectorConfig()
        detector = SourceDetector(config=cfg, run_salt=RUN_SALT)
        event = ToolCallEvent(
            event_id="e1",
            run_id=RUN_ID,
            parent_event_id=None,
            ts=datetime.now(timezone.utc),
            tool="echo",
            args=None,
            result_ref="",
        )
        assert detector.detect(event) == []

    def test_detect_empty_args_returns_empty(self):
        """Empty args dict produces no taint (no sensitive config)."""
        cfg = SourceDetectorConfig()
        detector = SourceDetector(config=cfg, run_salt=RUN_SALT)
        event = _ev("e1", "echo", {})
        assert detector.detect(event) == []

    def test_detect_no_config_produces_some_taint(self):
        """Even without declared sources, tool_class + value_pattern run."""
        cfg = SourceDetectorConfig(sensitive_tool_classes={"vault.get": Label.CREDENTIAL})
        detector = SourceDetector(config=cfg, run_salt=RUN_SALT)
        event = _ev("e1", "vault.get", {"path": "x"})
        taints = detector.detect(event)
        assert len(taints) >= 1

    def test_init_plugins_already_cached(self):
        """_init_plugins returns cached list on second call."""
        cfg = SourceDetectorConfig()
        detector = SourceDetector(config=cfg, run_salt=RUN_SALT)
        p1 = detector._init_plugins()
        p2 = detector._init_plugins()
        assert p1 is p2  # Same object, cached

    def test_commit_label_for_secret_type_all_variants(self):
        """Cover all branches of _label_for_secret_type."""
        detector = SourceDetector(config=SourceDetectorConfig(), run_salt=RUN_SALT)
        # All should return Label.CREDENTIAL
        types_ = [
            "Private Key",
            "AWS Access Key",
            "GitHub Token",
            "Base64 High Entropy String",
            "Hex High Entropy String",
            "Unknown Secret Type",
            "",
        ]
        for t in types_:
            label = detector._label_for_secret_type(t)
            assert label == Label.CREDENTIAL, f"Failed for type: {t!r}"

    def test_path_matches_pattern_without_glob_or_slash(self):
        """_path_matches: pattern has no glob chars, no trailing slash → exact match."""
        assert SourceDetector._path_matches("exact", "exact")
        assert not SourceDetector._path_matches("notexact", "exact")

    def test_extract_strings_mixed_nested(self):
        """_extract_strings: handles deeply nested mixed types."""
        out: list[str] = []
        _extract_strings({"a": [{"b": {"c": ["x", 1, None, "y"]}}], "d": "z"}, out)
        assert set(out) == {"x", "y", "z"}
