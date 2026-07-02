"""QadarSession — compose Pillar 1 + Pillar 2 + hash-chained ledger (§3).

QadarSession.observe(event) -> list[Finding] is THE public surface of Qadar.
It composes:

    TaintEngine.observe(event)   — Pillar 1: IFC taint + provenance
    MonitorSet.observe(event)    — Pillar 2: ptLTL ordering contract monitors

and for every finding produced:

    FindingLedger.append(finding)  — append-only hash-chained ledger
    ProofEmitter.emit(finding)     — value-free boundary crossing

The caller only ever calls observe() — all composition, ledger-keeping,
proof emission, and ordering are hidden inside (Ousterhout deep module).

DESIGN LAW (non-negotiable):
    - DETERMINISM: same event sequence → same findings, same ledger tail,
      same proof records.
    - FAIL-CLOSED: observe(None) returns []; verify_chain() fails on tamper.
"""

from __future__ import annotations

import hashlib
import json
import os
from typing import Any

from qadar.domain import Finding, ProofRecord, ToolCallEvent
from qadar.engine import TaintEngine
from qadar.monitor import MonitorSet
from qadar.proof import ProofEmitter

# ---------------------------------------------------------------------------
# FindingLedger — lightweight hash-chained ledger for Qadar Findings
# ---------------------------------------------------------------------------

GENESIS: str = hashlib.sha256(b"QADAR-FINDING-GENESIS").hexdigest()
"""Chain root — the ``prev_hash`` of the first record.

Every FindingLedger starts from this fixed seed so two ledgers with
identical finding sequences produce identical chain hashes (INV4).
"""


def _canonical_finding(finding: Finding) -> bytes:
    """Serialize a Finding's integrity fields into deterministic canonical JSON.

    Only the fields that define the finding's content are included.
    Finding-id sequencing is deterministic; if a caller replays the same
    events, the same finding_ids are produced.
    """
    payload: dict[str, Any] = {
        "finding_id": finding.finding_id,
        "tier": finding.tier.value,
        "source_ref": finding.source_ref,
        "sink_ref": finding.sink_ref,
        "evidence": finding.evidence,
        "data_class": finding.data_class,
        "contract_id": finding.contract_id,
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()


def _compute_chain_hash(prev_hash: str, content_hash: str) -> str:
    """SHA-256(prev_hash || content_hash)."""
    return hashlib.sha256((prev_hash + content_hash).encode()).hexdigest()


class FindingLedger:
    """Append-only, hash-chained ledger for Qadar Findings.

    Two modes:
      - **in-memory** (ledger_path=None): records kept in a list.
      - **file-backed** (ledger_path=<path>): each append writes a JSONL
        line to disk.

    Both modes produce identical chain hashes for identical finding
    sequences (determinism, INV4).

    Usage::

        ledger = FindingLedger()  # in-memory
        ledger.append(finding)
        assert ledger.verify_chain()
        print(ledger.tail_hash)
    """

    def __init__(self, ledger_path: str | None = None) -> None:
        self._path = ledger_path
        self._prev_hash = GENESIS
        self._records: list[dict[str, Any]] = []

        # If file exists, recover chain state
        if ledger_path is not None and os.path.exists(ledger_path):
            self._recover_from_file()

    # ------------------------------------------------------------------
    # Core operations
    # ------------------------------------------------------------------

    def append(self, finding: Finding) -> str:
        """Append *finding* to the ledger and return the new tail hash.

        Parameters
        ----------
        finding : Finding
            The finding to record.

        Returns
        -------
        str
            The hex-encoded SHA-256 chain hash of this record.
        """
        content = _canonical_finding(finding)
        content_hash = hashlib.sha256(content).hexdigest()
        chain_hash = _compute_chain_hash(self._prev_hash, content_hash)

        record: dict[str, Any] = {
            "prev_hash": self._prev_hash,
            "hash": chain_hash,
            "finding_id": finding.finding_id,
            "tier": finding.tier.value,
            "source_ref": finding.source_ref,
            "sink_ref": finding.sink_ref,
            "evidence": finding.evidence,
            "data_class": finding.data_class,
            "contract_id": finding.contract_id,
        }

        self._records.append(record)

        if self._path is not None:
            with open(self._path, "a") as fh:
                fh.write(json.dumps(record, sort_keys=True) + "\n")

        self._prev_hash = chain_hash
        return chain_hash

    def verify_chain(self) -> bool:
        """Verify the integrity of every record in the ledger.

        Recomputes every chain hash and checks against stored values.
        An empty ledger is vacuously intact.

        Returns
        -------
        bool
            True if the chain is intact, False if tampering is detected.
        """
        if not self._records and self._path is None:
            return True

        # Verify in-memory records
        expected_prev = GENESIS
        for record in self._records:
            if record.get("prev_hash") != expected_prev:
                return False

            # Reconstruct canonical content from stored fields
            content = json.dumps(
                {
                    "finding_id": record.get("finding_id", ""),
                    "tier": record.get("tier", ""),
                    "source_ref": record.get("source_ref", ""),
                    "sink_ref": record.get("sink_ref", ""),
                    "evidence": record.get("evidence", {}),
                    "data_class": record.get("data_class"),
                    "contract_id": record.get("contract_id"),
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode()

            content_hash = hashlib.sha256(content).hexdigest()
            expected_hash = _compute_chain_hash(expected_prev, content_hash)

            if record.get("hash") != expected_hash:
                return False

            expected_prev = expected_hash

        # If file-backed, also verify file integrity matches memory
        if self._path is not None and os.path.exists(self._path):
            return self._verify_file()

        return True

    # ------------------------------------------------------------------
    # Properties
    # ------------------------------------------------------------------

    @property
    def tail_hash(self) -> str:
        """The hex-encoded chain hash of the most recent record (or GENESIS)."""
        return self._prev_hash

    @property
    def records(self) -> list[dict[str, Any]]:
        """Read-only access to in-memory records (for test introspection)."""
        return list(self._records)

    # ------------------------------------------------------------------
    # Internal — file recovery + verification
    # ------------------------------------------------------------------

    def _recover_from_file(self) -> None:
        """Scan existing ledger file to recover chain tail."""
        assert self._path is not None
        last_hash = GENESIS
        with open(self._path) as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                record = json.loads(line)
                last_hash = record.get("hash", GENESIS)
                self._records.append(record)
        self._prev_hash = last_hash

    def _verify_file(self) -> bool:
        """Verify the file-backed ledger independently of in-memory records."""
        assert self._path is not None
        expected_prev = GENESIS
        try:
            with open(self._path) as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    record = json.loads(line)

                    if record.get("prev_hash") != expected_prev:
                        return False

                    content = json.dumps(
                        {
                            "finding_id": record.get("finding_id", ""),
                            "tier": record.get("tier", ""),
                            "source_ref": record.get("source_ref", ""),
                            "sink_ref": record.get("sink_ref", ""),
                            "evidence": record.get("evidence", {}),
                            "data_class": record.get("data_class"),
                            "contract_id": record.get("contract_id"),
                        },
                        sort_keys=True,
                        separators=(",", ":"),
                    ).encode()

                    content_hash = hashlib.sha256(content).hexdigest()
                    expected_hash = _compute_chain_hash(expected_prev, content_hash)

                    if record.get("hash") != expected_hash:
                        return False

                    expected_prev = expected_hash
        except (json.JSONDecodeError, KeyError, ValueError):
            return False

        return True


# ---------------------------------------------------------------------------
# QadarSession — THE public surface (§3)
# ---------------------------------------------------------------------------


class QadarSession:
    """Compose Pillar 1 (TaintEngine) + Pillar 2 (MonitorSet) + hash-chained
    ledger + value-free proof emission.

    This is the single deep module callers use to run the entire forensic
    pipeline.  Each call to ``observe(event)``:

        1. Runs TaintEngine.observe(event) → taint findings.
        2. Runs MonitorSet.observe(event) → contract violation findings.
        3. Appends every finding to the FindingLedger.
        4. Emits a value-free ProofRecord for every finding.

    All findings, proof records, and ledger state are accumulated in the
    session — replayable, deterministic, auditable.

    Parameters
    ----------
    taint_engine : TaintEngine
        Pre-configured Pillar 1 engine (with source, sink, declass policy,
        run_id, run_salt already wired).
    monitor_set : MonitorSet
        Pre-configured Pillar 2 monitor set (C1, C2, C3).
    run_id : str
        Run identifier (used in ProofRecord timing).
    run_salt : str
        Per-run cryptographic salt (used in value commitments by the
        TaintEngine and in ProofRecords).
    ledger_path : str or None
        Optional filesystem path for the FindingLedger.  When None (default)
        the ledger is in-memory only.

    Usage::

        session = QadarSession(
            taint_engine=engine,
            monitor_set=monitors,
            run_id="run-001",
            run_salt="my-salt",
        )
        for event in stream:
            findings = session.observe(event)
            for f in findings:
                handle(f)

        assert session.verify_chain()
        print(f"Chain tail: {session.tail_hash}")
    """

    def __init__(
        self,
        taint_engine: TaintEngine,
        monitor_set: MonitorSet,
        *,
        run_id: str,
        run_salt: str,
        ledger_path: str | None = None,
    ) -> None:
        self._taint = taint_engine
        self._monitors = monitor_set
        self._ledger = FindingLedger(ledger_path=ledger_path)
        self._run_id = run_id
        self._run_salt = run_salt

        self._findings: list[Finding] = []
        self._proofs: list[ProofRecord] = []

    # ------------------------------------------------------------------
    # observe — THE public surface
    # ------------------------------------------------------------------

    def observe(self, event: ToolCallEvent | None) -> list[Finding]:
        """Process one tool-call event through both pillars.

        INV6: observe(None) or non-ToolCallEvent returns [].

        Returns
        -------
        list[Finding]
            All findings produced by this event (taint + contract
            violations), in deterministic order: Pillar 1 findings
            (CONFIRMED before POSSIBLE), then Pillar 2 findings
            (C1, C2, C3).
        """
        # INV6 guard
        if event is None or not isinstance(event, ToolCallEvent):
            return []

        # Run both pillars
        taint_findings = self._taint.observe(event)
        monitor_findings = self._monitors.observe(event)

        # Deterministic order: Pillar 1 (already sorted), then Pillar 2 (C1, C2, C3)
        all_findings = taint_findings + monitor_findings

        # Append to ledger + emit proofs
        for finding in all_findings:
            self._ledger.append(finding)
            self._findings.append(finding)

            # Emit value-free proof with current ledger root
            emitter = ProofEmitter(
                run_salt=self._run_salt,
                ledger_root=self._ledger.tail_hash,
                timing=f"{self._run_id}-{len(self._proofs):04d}",
            )
            proof = emitter.emit(finding)
            self._proofs.append(proof)

        return all_findings

    # ------------------------------------------------------------------
    # Properties
    # ------------------------------------------------------------------

    @property
    def findings(self) -> list[Finding]:
        """All findings accumulated across the session so far."""
        return list(self._findings)

    @property
    def proofs(self) -> list[ProofRecord]:
        """All value-free proof records emitted so far."""
        return list(self._proofs)

    @property
    def tail_hash(self) -> str:
        """The hex-encoded chain hash of the most recent ledger record."""
        return self._ledger.tail_hash

    # ------------------------------------------------------------------
    # Verification
    # ------------------------------------------------------------------

    def verify_chain(self) -> bool:
        """Verify the integrity of the session's finding ledger.

        Returns True only if every record's hash matches and every
        prev_hash links to the correct predecessor.  An empty ledger
        is vacuously intact.
        """
        return self._ledger.verify_chain()
