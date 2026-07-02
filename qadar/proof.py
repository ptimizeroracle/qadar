"""Qadar ProofEmitter — value-free boundary crossing for Findings.

ProofEmitter.emit(finding) → ProofRecord is the ONLY path by which
a Finding crosses the trust boundary.  The ProofRecord carries:

    - finding_id, tier, class_or_contract  (structural labels)
    - refs  (event IDs from provenance path ONLY)
    - value_commitment  (HMAC hex digest, NEVER the raw value)
    - ledger_root, timing  (caller-provided, no raw args)

The INV8 invariant (value-free proof) is enforced at construction:
the emitter NEVER includes raw arg values, tool arguments, sink
destinations, or any content from the original event that is not
a pre-computed commitment.

Design (Ousterhout deep module):
    One call: emit(finding) → ProofRecord.  The caller never needs to
    understand ref extraction, field scoping, or the INV8 boundary
    rules — those are all hidden inside.
"""

from __future__ import annotations

from qadar.domain import Finding, ProofRecord, Tier

# ---------------------------------------------------------------------------
# ProofEmitter
# ---------------------------------------------------------------------------


class ProofEmitter:
    """Emit value-free ProofRecords from Findings.

    The ProofRecord is the ONLY structure that leaves the trust boundary.
    It is guaranteed to contain NO raw arg/value from the original
    tool-call — only commitments, structural refs, and labels (INV8).

    Parameters
    ----------
    run_salt : str
        Per-run cryptographic salt for value commitments.  Kept
        available for future commitment derivations.
    ledger_root : str
        The current hash-chain tail (ledger root) at emission time.
    timing : str
        A sequence-counter or logical timestamp.  MUST NOT be
        wall-clock (non-deterministic).

    Usage::

        emitter = ProofEmitter(run_salt="salt", ledger_root="abc123",
                               timing="seq-0042")
        record = emitter.emit(finding)
        # record is safe to transmit across trust boundaries
    """

    def __init__(
        self,
        run_salt: str,
        ledger_root: str = "",
        timing: str = "",
    ) -> None:
        self._run_salt = run_salt
        self._ledger_root = ledger_root
        self._timing = timing
        self._seq: int = 0
        """Logical emission sequence counter (derived timing if none given)."""

    # ------------------------------------------------------------------
    # emit — THE boundary crossing
    # ------------------------------------------------------------------

    def emit(self, finding: Finding) -> ProofRecord:
        """Cross the trust boundary: Finding → value-free ProofRecord.

        Only structural fields are extracted.  Raw arg values
        (sink_destination, tool args, any non-commitment evidence
        strings) are deliberately EXCLUDED.

        INV8 guarantee: no field of the returned ProofRecord contains
        any raw value from the original tool-call input.

        Returns
        -------
        ProofRecord
            A value-free proof record safe for cross-boundary
            transmission.
        """
        # --- class_or_contract: structural label only ---
        # CONFIRMED/POSSIBLE → data_class ("taint-leak")
        # CONTRACT_VIOLATION → contract_id ("C1", "C2", "C3")
        if finding.tier == Tier.CONTRACT_VIOLATION:
            class_or_contract = finding.contract_id or ""
        else:
            class_or_contract = finding.data_class or ""

        # --- refs: structural event IDs ONLY ---
        # Source: source_ref, sink_ref, provenance_path nodes.
        # Deliberately EXCLUDED: sink_destination, tool names, arg values.
        refs = _extract_refs(finding)

        # --- value_commitment: pre-computed HMAC hex ONLY ---
        # For CONFIRMED findings: evidence["taint_commitment"] is an
        # HMAC-SHA256 hex digest — a one-way commitment, NOT the raw value.
        # For POSSIBLE / CONTRACT_VIOLATION: None.
        value_commitment: str | None = None
        if finding.tier == Tier.CONFIRMED:
            value_commitment = finding.evidence.get("taint_commitment")

        # --- Build the value-free record ---
        self._seq += 1
        timing = self._timing if self._timing else f"seq-{self._seq:06d}"

        return ProofRecord(
            finding_id=finding.finding_id,
            tier=finding.tier,
            class_or_contract=class_or_contract,
            refs=refs,
            value_commitment=value_commitment,
            ledger_root=self._ledger_root,
            timing=timing,
        )


# ---------------------------------------------------------------------------
# Internal — ref extraction (ONLY structural event IDs)
# ---------------------------------------------------------------------------


def _extract_refs(finding: Finding) -> list[str]:
    """Extract structural event IDs from a Finding.

    Collects source_ref, sink_ref, and provenance_path nodes into a
    deduplicated, sorted list.

    DELIBERATELY EXCLUDES:
        - sink_destination (raw URL from args — violates INV8)
        - tool names
        - any other evidence field that could contain raw arg values

    Returns
    -------
    list[str]
        Deduplicated, sorted list of event IDs.
    """
    refs: set[str] = set()

    # source_ref and sink_ref are always structural event IDs
    if finding.source_ref:
        refs.add(finding.source_ref)
    if finding.sink_ref:
        refs.add(finding.sink_ref)

    # provenance_path: list of event IDs tracing the taint path
    path = finding.evidence.get("provenance_path")
    if isinstance(path, list):
        for node in path:
            if isinstance(node, str) and node:
                refs.add(node)

    return sorted(refs)
