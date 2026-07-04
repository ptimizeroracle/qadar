"""Qadar TaintEngine — Pillar 1 core: observe ToolCallEvents and emit Findings.

The TaintEngine is the central deep module of Qadar's IFC taint system (§3).
It composes SourceDetector (taint birth), SinkClassifier (egress detection),
DeclassPolicy (authorization), and ProvenanceGraph (data-dep tracing) behind
a single narrow interface::

    engine = TaintEngine(source_detector, sink_classifier, declass_policy,
                         run_id="run-001", run_salt="salt")
    for event in events:
        for finding in engine.observe(event):
            report(finding)

The caller NEVER needs to understand propagation, commitment matching,
sink checking, or declassification — those are all hidden inside.

DESIGN LAW (non-negotiable):
    - DETERMINISM: identical event sequence → identical findings, identical
      finding_ids.  No wall-clock, no randomness, no repr()/set-order in
      any decision path.
    - DATA-DEPENDENCY ONLY: taint propagates from A to B IFF B's args
      contain a value whose commitment matches a live taint from A (or
      A's output is explicitly referenced in B's args for label-only
      taint).  Pure causality NEVER propagates taint (INV2).
    - FAIL-CLOSED: malformed events return empty list, never raise (INV6).
"""

from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any

from qadar.declass import DeclassPolicy
from qadar.domain import Finding, Label, SinkInfo, Taint, Tier, ToolCallEvent
from qadar.graph import ProvenanceGraph
from qadar.sinks import SinkClassifier
from qadar.sources import SourceDetector

# ---------------------------------------------------------------------------
# Helpers — canonical string representation for deterministic hashing
# ---------------------------------------------------------------------------


def _canonical_str(s: str) -> str:
    """Normalise a string for stable HMAC hashing.

    If the string is valid JSON, serialise with sorted keys and compact
    separators.  Otherwise return the raw string unchanged.

    RFC 8785 JCS-inspired — the goal is that the same logical value
    always produces the same byte sequence regardless of Python version,
    JSON formatting, or dict ordering.
    """
    try:
        parsed = json.loads(s)
        return json.dumps(parsed, sort_keys=True, separators=(",", ":"))
    except (json.JSONDecodeError, TypeError):
        return s


def _extract_strings(obj: Any, out: list[str]) -> None:
    """Recursively extract all leaf string values from a nested dict/list.

    Mutates `out` in-place to avoid creating intermediate lists on deeply
    nested args.  Only str-typed leaves are collected; None, int, float,
    bool are skipped.
    """
    if isinstance(obj, str):
        out.append(obj)
    elif isinstance(obj, dict):
        for v in obj.values():
            _extract_strings(v, out)
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            _extract_strings(item, out)
    # else: int, float, bool, None — skip


def _make_commitment(salt: bytes, value: str) -> str:
    """Produce a deterministic HMAC-SHA256 commitment for a string value.

    C = HMAC-SHA256(salt, canonical(value))

    When the native ``qadar_core`` (Rust + PyO3) extension is importable, the
    HMAC compute is delegated to it — it is byte-identical to this Python
    reference (differential-tested across a 15-value corpus) and releases the
    GIL for the cryptographic work. If the extension is absent, the pure-Python
    reference path runs unchanged. Either way the OUTPUT is identical (INV4),
    so callers and the 1078-test suite see no behavioural difference.
    """
    if _QADAR_CORE is not None:
        return _QADAR_CORE.make_commitment(salt, value)
    canonical = _canonical_str(value)
    digest = hmac.digest(salt, canonical.encode("utf-8"), hashlib.sha256)
    return digest.hex()


# Lazily probe for the native Rust core (qadar_core PyO3 module). Absence is
# fine — the pure-Python reference path above is the fallback. Presence just
# speeds up the hot commitment loop and exercises the Rust core in production.
_QADAR_CORE = None
try:  # pragma: no cover - import probe, not logic under test
    import qadar_core as _qc  # type: ignore[import-not-found]

    # Sanity: the functions must exist and be callable before we trust it.
    # `decide_sink_py` is checked too so the wired sink-decision path activates
    # only when the proven kernel is genuinely present.
    if (
        hasattr(_qc, "make_commitment")
        and callable(_qc.make_commitment)
        and hasattr(_qc, "decide_sink_py")
        and callable(_qc.decide_sink_py)
    ):
        _QADAR_CORE = _qc
except ImportError:
    _QADAR_CORE = None


# ---------------------------------------------------------------------------
# TaintEngine
# ---------------------------------------------------------------------------


class TaintEngine:
    """Pillar 1 core: observe tool-call events and emit taint Findings.

    The engine tracks taint across a session's event stream.  Each call to
    observe(event) may return zero or more Findings when sensitive data
    reaches an egress sink without authorization.

    Parameters
    ----------
    source_detector : SourceDetector
        Births taint from tool-call events (declared paths, tool classes,
        value-pattern detection).
    sink_classifier : SinkClassifier
        Classifies events as egress sinks with destination info.
    declass_policy : DeclassPolicy
        Authorizes (label, sink) pairs via OPA/Rego.
    run_id : str
        Run identifier used to generate deterministic finding IDs.
    run_salt : str
        Per-run cryptographic salt for value commitments.  Must be
        identical across replay for deterministic findings (INV4).

    Usage::

        engine = TaintEngine(
            SourceDetector(config, run_salt="salt"),
            SinkClassifier(),
            DeclassPolicy(),
            run_id="run-001", run_salt="salt",
        )
        findings = engine.observe(event)
    """

    def __init__(
        self,
        source_detector: SourceDetector,
        sink_classifier: SinkClassifier,
        declass_policy: DeclassPolicy,
        *,
        run_id: str,
        run_salt: str,
    ) -> None:
        self._source = source_detector
        self._sink = sink_classifier
        self._declass = declass_policy
        self._run_id = run_id
        self._run_salt = run_salt.encode("utf-8") if run_salt else b""

        # Provenance graph — holds events, causal edges, data-dep edges
        self._graph = ProvenanceGraph()

        # Per-node live taints: event_id -> list of Taint (deterministic insertion order)
        self._live_taints: dict[str, list[Taint]] = {}

        # Commitment index: commitment hex string -> set of origin event_ids
        # Used for O(1) lookup during propagation: does any live commitment
        # match a value in the current event's args?
        self._commitment_births: dict[str, set[str]] = {}

        # Chain tracking: commitment -> most recent event_id that consumed it.
        # When a new event matches a commitment, the data-dep edge is drawn
        # from the LAST event that saw the value (not the birth origin).
        # This creates a proper n-hop chain (ev-1→ev-2→ev-3→ev-4) instead
        # of a star topology (ev-1→ev-2, ev-1→ev-3, ev-1→ev-4) and is
        # required for S5's full N-hop provenance paths.
        self._commitment_last_seen: dict[str, str] = {}

        # Sequential finding counter (deterministic finding_id generation)
        self._finding_seq: int = 0

    # ------------------------------------------------------------------
    # Public port (§3 contract: observe(event) -> list[Finding])
    # ------------------------------------------------------------------

    def observe(self, event: ToolCallEvent) -> list[Finding]:
        """Process one tool-call event and return any new Findings.

        The algorithm executes six steps in order (§3):
          1. Add event to graph + causal edge to parent.
          2. Birth: run SourceDetector on the event → new taints.
          3. Propagation: check if event args reference any live commitments
             from other nodes; if so, add data-dep edges and propagate taint.
          4. Sink check: if event is an egress sink, check each live taint
             against the DeclassPolicy.
          5. Emit CONFIRMED (commitment in egress, unauthorized) or
             POSSIBLE (label-only, unauthorized) findings.
          6. Declassification: authorized egresses kill the taint (no finding).

        INV6 (fail-closed): None or non-ToolCallEvent returns [].
        """
        # INV6 guard
        if event is None or not isinstance(event, ToolCallEvent):
            return []

        eid = event.event_id

        # --- Step 1: Graph registration + causal edge ---
        self._graph.add_event(event)
        if event.parent_event_id is not None:
            self._graph.add_causal_edge(event.parent_event_id, eid)

        # --- Step 2: Birth ---
        born = self._source.detect(event)  # already handles args=None
        self._register_births(eid, born)

        # --- Step 3: Propagation (data-dependency only) ---
        self._propagate(event)

        # --- Step 4-5: Sink check + Finding emission ---
        findings = self._check_sink(event)

        return findings

    # ------------------------------------------------------------------
    # Birth registration
    # ------------------------------------------------------------------

    def _register_births(self, event_id: str, taints: list[Taint]) -> None:
        """Register newly born taints as live at *event_id*.

        Each taint is added to the live-taint list for this node, and
        commitments are indexed for fast propagation matching.
        The chain tracking dict is seeded so the first consumer draws
        its edge from the birth event.
        """
        if not taints:
            return
        if event_id not in self._live_taints:
            self._live_taints[event_id] = []
        for t in taints:
            self._live_taints[event_id].append(t)
            if t.commitment is not None:
                self._commitment_births.setdefault(t.commitment, set()).add(
                    event_id
                )
                # Seed the chain: birth event is the first "last seen" node
                self._commitment_last_seen.setdefault(t.commitment, event_id)

    # ------------------------------------------------------------------
    # Propagation (INV2: data-dependency ONLY)
    # ------------------------------------------------------------------

    def _propagate(self, event: ToolCallEvent) -> None:
        """Check if *event* consumes values matching any live commitment.

        For each leaf string value in event.args, compute its commitment
        and check if it matches any live commitment in the graph.  If so:
          - Add a data-dep edge from the LAST event that saw this commitment
            (chain tracking) to this event.
          - Update the chain so the next hop draws from this event.
          - The corresponding taint(s) become live at this event.

        Pure causality (parent_event_id) does NOT trigger propagation here —
        the causal edge was already added in step 1 for sequencing but is
        never traversed for taint propagation.

        This is the INV2 enforcement point: a downstream event MUST contain
        an actual VALUE present in args from the tainted origin for taint
        to propagate.

        The chain tracking (via _commitment_last_seen) ensures multi-hop
        provenance paths trace through every intermediate event rather
        than jumping directly from birth origin to final sink.  This is
        required for S5's full N-hop provenance path.
        """
        if event.args is None or not self._commitment_births:
            return

        eid = event.event_id

        # Extract all leaf string values from args
        strings: list[str] = []
        _extract_strings(event.args, strings)
        if not strings:
            return

        # For each unique commitment that lives in the graph, check if any
        # string value in this event's args produces the same commitment.
        seen_commitments: set[str] = set()
        taints_to_propagate: list[Taint] = []

        for val in strings:
            if not isinstance(val, str) or not val:
                continue
            c = _make_commitment(self._run_salt, val)
            if c in self._commitment_births and c not in seen_commitments:
                seen_commitments.add(c)
                # Chain: draw edge from the LAST event that saw this commitment
                last_eid = self._commitment_last_seen.get(c)
                if last_eid is not None and last_eid != eid:
                    self._graph.add_datadep_edge(last_eid, eid)
                # Update the chain — this event is now the last-to-see
                self._commitment_last_seen[c] = eid
                # Find the original taint(s) for this commitment
                for origin_id in self._commitment_births[c]:
                    for t in self._live_taints.get(origin_id, []):
                        if t.commitment == c:
                            taints_to_propagate.append(t)

        if taints_to_propagate:
            if eid not in self._live_taints:
                self._live_taints[eid] = []
            # Deduplicate before extending: (commitment, origin_event_id) key
            existing_keys = {
                (t.commitment, t.origin_event_id)
                for t in self._live_taints[eid]
            }
            for t in taints_to_propagate:
                key = (t.commitment, t.origin_event_id)
                if key not in existing_keys:
                    self._live_taints[eid].append(t)
                    existing_keys.add(key)

    # ------------------------------------------------------------------
    # Sink check + Finding emission (INV1, INV5)
    # ------------------------------------------------------------------

    def _check_sink(self, event: ToolCallEvent) -> list[Finding]:
        """Check if *event* is an egress sink with live taint.

        For each live taint at this event:
          - If the taint has a commitment AND the sink is unauthorized:
            → CONFIRMED finding (the concrete value reached egress).
          - If the taint has NO commitment (label-only) AND the sink is
            unauthorized: → POSSIBLE finding (label was present, but no
            concrete value commitment matched).

        If the sink IS authorized (declassification), the taint is
        killed — no finding is emitted (INV3).

        Returns findings in deterministic order (sorted by tier then
        finding_id).

        Taints are deduplicated by (commitment, origin_event_id) to
        prevent double-reporting when the same value is matched by
        multiple source-detection layers (e.g., declared-path AND
        entropy-based secret detection).

        NATIVE PATH (qadar_core present): the tier decision + finding_id
        assignment + ordering are delegated to the Kani-proven Rust
        ``decide_sink`` loop — the crux INV1 no-early-exit property that
        the proofs target. Python still computes ``authorized`` per-taint
        (via OPA / DeclassPolicy — policy stays on the Python side) and
        builds the evidence dict (which needs Python-only objects:
        ``repr(label)`` and ``provenance_path`` as a list of event-id
        strings). The two paths are behavior-identical.
        """
        sink_info = self._sink.classify(event)
        if sink_info is None or not sink_info.is_egress:
            return []

        eid = event.event_id
        live = self._live_taints.get(eid, [])
        if not live:
            return []

        # Deduplicate taints by (commitment, origin_event_id).
        # When the same value is born via multiple layers (declared path
        # AND entropy detection), we get duplicate Taint records with the
        # same commitment and origin — only the first one matters.
        seen: set[tuple[str | None, str]] = set()
        unique_taints: list[Taint] = []
        for t in live:
            key = (t.commitment, t.origin_event_id)
            if key not in seen:
                seen.add(key)
                unique_taints.append(t)

        # -----------------------------------------------------------------
        # NATIVE PATH — delegate the decision loop to the proven Rust core.
        # Python computes `authorized` (OPA) and builds evidence; Rust owns
        # the tier decision, finding_id assignment, and ordering (INV1/INV5).
        # -----------------------------------------------------------------
        if _QADAR_CORE is not None:
            return self._check_sink_native(unique_taints, eid, sink_info)

        # -----------------------------------------------------------------
        # PYTHON FALLBACK — identical observable behaviour.
        # -----------------------------------------------------------------
        findings: list[Finding] = []

        for taint in unique_taints:
            label = taint.label
            authorized = self._declass.is_authorized(label, sink_info)

            if authorized:
                # INV3: declassification kills the taint — no finding
                continue

            if taint.commitment is not None:
                # 🔴 CONFIRMED: concrete commitment reached unauthorized egress
                evidence_path = self._graph.path(taint.origin_event_id, eid)
                findings.append(
                    self._make_finding(
                        tier=Tier.CONFIRMED,
                        source_ref=taint.origin_event_id,
                        sink_ref=eid,
                        evidence={
                            "taint_commitment": taint.commitment,
                            "taint_label": repr(label),
                            "sink_destination": sink_info.destination,
                            "sink_class": sink_info.dest_class,
                            "provenance_path": evidence_path,
                            "birth_method": taint.birth_method,
                        },
                    )
                )
            else:
                # 🟡 POSSIBLE: label-only taint at unauthorized egress
                evidence_path = self._graph.path(taint.origin_event_id, eid)
                findings.append(
                    self._make_finding(
                        tier=Tier.POSSIBLE,
                        source_ref=taint.origin_event_id,
                        sink_ref=eid,
                        evidence={
                            "taint_label": repr(label),
                            "sink_destination": sink_info.destination,
                            "sink_class": sink_info.dest_class,
                            "provenance_path": evidence_path,
                            "reason": "label-only taint (no commitment match)",
                            "birth_method": taint.birth_method,
                        },
                    )
                )

        # Deterministic ordering: CONFIRMED before POSSIBLE, then by finding_id
        findings.sort(key=lambda f: (f.tier.value, f.finding_id))
        return findings

    def _check_sink_native(
        self,
        unique_taints: list[Taint],
        sink_event_id: str,
        sink_info: SinkInfo,
    ) -> list[Finding]:
        """Native sink decision — the proven Rust ``decide_sink`` runs the loop.

        Python computes ``authorized`` per-taint (OPA — policy stays here),
        then hands the taint tuples to ``qadar_core.decide_sink_py`` which runs
        the Kani-proven decision loop (tier + finding_id + sort). Python maps
        each returned decision back to its originating ``Taint`` and builds the
        evidence dict (needs ``repr(label)`` + ``provenance_path`` — Python-only
        objects). The finding_id and severity come from Rust so the counter and
        ordering are authoritative and proven.

        INV1: the Rust loop iterates ALL taints and never breaks past an
        authorized one. INV5: tier chosen by commitment presence. INV3:
        authorized taints emit nothing.
        """
        # Map string event ids to stable u32 indices for the Rust core.
        # We only need indices for the taints at this sink, so a dense
        # per-call mapping keyed by origin_event_id is deterministic.
        id_map: dict[str, int] = {}
        rust_taints: list[tuple[int, str | None, bool, str]] = []
        for taint in unique_taints:
            label = taint.label
            authorized = self._declass.is_authorized(label, sink_info)
            idx = id_map.setdefault(taint.origin_event_id, len(id_map))
            rust_taints.append(
                (idx, taint.commitment, authorized, taint.birth_method)
            )

        decisions, new_seq = _QADAR_CORE.decide_sink_py(
            rust_taints,
            0,  # sink_event_index — unused by the decision (only for evidence)
            self._run_id,
            self._finding_seq,
        )
        # Rust advanced the counter; store it back so subsequent sinks continue
        # the sequence. This is what makes the wired path authoritative.
        self._finding_seq = new_seq

        # Build Python Findings from the Rust decisions, mapping each decision's
        # taint_index back to the originating Taint for evidence construction.
        findings: list[Finding] = []
        for taint_index, tier_str, finding_id, severity in decisions:
            taint = unique_taints[taint_index]
            label = taint.label
            tier = Tier.CONFIRMED if tier_str == "CONFIRMED" else Tier.POSSIBLE
            evidence_path = self._graph.path(taint.origin_event_id, sink_event_id)
            if tier == Tier.CONFIRMED:
                evidence: dict[str, Any] = {
                    "taint_commitment": taint.commitment,
                    "taint_label": repr(label),
                    "sink_destination": sink_info.destination,
                    "sink_class": sink_info.dest_class,
                    "provenance_path": evidence_path,
                    "birth_method": taint.birth_method,
                }
            else:
                evidence = {
                    "taint_label": repr(label),
                    "sink_destination": sink_info.destination,
                    "sink_class": sink_info.dest_class,
                    "provenance_path": evidence_path,
                    "reason": "label-only taint (no commitment match)",
                    "birth_method": taint.birth_method,
                }
            findings.append(
                Finding(
                    finding_id=finding_id,
                    tier=tier,
                    source_ref=taint.origin_event_id,
                    sink_ref=sink_event_id,
                    evidence=evidence,
                    severity=severity,
                    data_class="taint-leak",
                )
            )

        # The Rust core already sorted by (tier.value, finding_id); keep that
        # order — do NOT re-sort in Python (that would mask a Rust ordering bug
        # and defeat the purpose of wiring the proven path).
        return findings

    # ------------------------------------------------------------------
    # Finding factory
    # ------------------------------------------------------------------

    def _make_finding(
        self,
        *,
        tier: Tier,
        source_ref: str,
        sink_ref: str,
        evidence: dict[str, Any],
    ) -> Finding:
        """Create a Finding with a deterministic, sequential finding_id."""
        self._finding_seq += 1
        finding_id = f"{self._run_id}-{self._finding_seq:04d}"
        return Finding(
            finding_id=finding_id,
            tier=tier,
            source_ref=source_ref,
            sink_ref=sink_ref,
            evidence=evidence,
            severity=8 if tier == Tier.CONFIRMED else 5,
            data_class=(
                "taint-leak" if tier in (Tier.CONFIRMED, Tier.POSSIBLE) else None
            ),
        )

    # ------------------------------------------------------------------
    # Introspection (for tests / debugging)
    # ------------------------------------------------------------------

    @property
    def graph(self) -> ProvenanceGraph:
        """The underlying provenance graph (read-only for test inspection)."""
        return self._graph

    @property
    def live_taints(self) -> dict[str, list[Taint]]:
        """Snapshot of live taints per event_id (read-only for test inspection)."""
        return dict(self._live_taints)

    def __repr__(self) -> str:
        return (
            f"TaintEngine(run_id='{self._run_id}', "
            f"events={self._graph.nodes()}, "
            f"findings={self._finding_seq})"
        )
