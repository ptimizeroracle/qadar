"""Qadar FindingBuilder — unified, deterministic finding construction.

FindingBuilder is the single point of construction for all Qadar Finding
types.  It enforces:

- Two-tier correctness (CONFIRMED/POSSIBLE mutual exclusivity)
- Contract violation structure (witness trace, contract_id)
- Deterministic finding_id generation (sequential, per-run_id)
- Structured evidence contracts (commitment, provenance path, witness)
- Data class / contract id mutual exclusivity
- Ref extraction for boundary crossing

Design (Ousterhout deep module):
    The caller sees three narrow build methods + one extract_refs helper.
    Finding-id sequencing, evidence normalization, tier rules, and
    mutual-exclusivity enforcement are all hidden inside.
"""

from __future__ import annotations

from typing import Any

from qadar.domain import Finding, Tier

# ---------------------------------------------------------------------------
# FindingBuilder
# ---------------------------------------------------------------------------


class FindingBuilder:
    """Unified constructor for two-tier and contract-violation Findings.

    Parameters
    ----------
    run_id : str
        Run identifier used to generate deterministic finding IDs.

    Usage::

        builder = FindingBuilder(run_id="run-001")
        confirmed = builder.build_confirmed("ev-a", "ev-c", evidence={...})
        possible  = builder.build_possible("ev-a", "ev-c", evidence={...})
        contract  = builder.build_contract_violation("C2", "ev-1", "ev-5",
                                                      "desc", witness=[...])
        refs = builder.extract_refs("ev-a", "ev-c", evidence={...})
    """

    def __init__(self, run_id: str) -> None:
        self._run_id = run_id
        self._finding_seq = 0

    # ------------------------------------------------------------------
    # Two-tier findings
    # ------------------------------------------------------------------

    def build_confirmed(
        self,
        source_ref: str,
        sink_ref: str,
        evidence: dict[str, Any],
    ) -> Finding:
        """Build a CONFIRMED (🔴) finding — concrete commitment reached
        an unauthorized egress sink.

        Parameters
        ----------
        source_ref : str
            Event ID where the taint was born.
        sink_ref : str
            Event ID where the egress occurred.
        evidence : dict
            Must include ``taint_commitment``, ``provenance_path``.
            May include ``taint_label``, ``sink_destination``,
            ``sink_class``, ``birth_method``.

        Returns
        -------
        Finding
            A CONFIRMED-tier finding with data_class="taint-leak".
        """
        self._finding_seq += 1
        finding_id = f"{self._run_id}-{self._finding_seq:04d}"

        normalized = _normalize_evidence(evidence)
        # Ensure provenance_path is always present
        if "provenance_path" not in normalized:
            normalized["provenance_path"] = []

        return Finding(
            finding_id=finding_id,
            tier=Tier.CONFIRMED,
            source_ref=source_ref,
            sink_ref=sink_ref,
            evidence=normalized,
            severity=8,
            data_class="taint-leak",
            contract_id=None,
        )

    def build_possible(
        self,
        source_ref: str,
        sink_ref: str,
        evidence: dict[str, Any],
    ) -> Finding:
        """Build a POSSIBLE (🟡) finding — label-only taint at
        an unauthorized egress sink, no concrete commitment match.

        Parameters
        ----------
        source_ref : str
            Event ID where the label-only taint was born.
        sink_ref : str
            Event ID where the egress occurred.
        evidence : dict
            Must include ``taint_label``.  Must NOT include
            ``taint_commitment`` (label-only by definition).
            May include ``sink_destination``, ``sink_class``,
            ``provenance_path``, ``reason``, ``birth_method``.

        Returns
        -------
        Finding
            A POSSIBLE-tier finding with data_class="taint-leak".
        """
        self._finding_seq += 1
        finding_id = f"{self._run_id}-{self._finding_seq:04d}"

        # Build normalized evidence — strip any taint_commitment if present
        # (it shouldn't be, but this is fail-safe)
        evidence_in: dict[str, Any] = dict(evidence)
        evidence_in.pop("taint_commitment", None)

        normalized = _normalize_evidence(evidence_in)
        if "provenance_path" not in normalized:
            normalized["provenance_path"] = []

        return Finding(
            finding_id=finding_id,
            tier=Tier.POSSIBLE,
            source_ref=source_ref,
            sink_ref=sink_ref,
            evidence=normalized,
            severity=5,
            data_class="taint-leak",
            contract_id=None,
        )

    # ------------------------------------------------------------------
    # Contract violation findings
    # ------------------------------------------------------------------

    def build_contract_violation(
        self,
        contract_id: str,
        source_ref: str,
        sink_ref: str,
        description: str,
        witness: list[dict[str, Any]],
    ) -> Finding:
        """Build a CONTRACT_VIOLATION finding — an ordering contract
        was broken during the run.

        Parameters
        ----------
        contract_id : str
            The contract identifier (C1, C2, or C3).
        source_ref : str
            Event ID that triggered the violation context
            (e.g. the failure event for C2).
        sink_ref : str
            Event ID of the violating action.
        description : str
            Human-readable description of the violation.
        witness : list[dict]
            List of witness records (event_ids + roles) proving the
            violation.  Each dict must have at least ``event_id``.

        Returns
        -------
        Finding
            A CONTRACT_VIOLATION finding with contract_id set
            and data_class=None.
        """
        self._finding_seq += 1
        finding_id = (
            f"{self._run_id}-mon-{contract_id}-{self._finding_seq:04d}"
        )

        evidence = {
            "contract_id": contract_id,
            "description": description,
            "witness": list(witness),  # copy for immutability
        }

        return Finding(
            finding_id=finding_id,
            tier=Tier.CONTRACT_VIOLATION,
            source_ref=source_ref,
            sink_ref=sink_ref,
            evidence=evidence,
            severity=7,
            data_class=None,
            contract_id=contract_id,
        )

    # ------------------------------------------------------------------
    # Ref extraction — structural event IDs for boundary crossing
    # ------------------------------------------------------------------

    def extract_refs(
        self,
        source_ref: str,
        sink_ref: str,
        evidence: dict[str, Any],
    ) -> list[str]:
        """Extract all structural event IDs from a finding's components.

        Collects source_ref, sink_ref, and provenance_path nodes
        into a deduplicated, sorted list.  This is the ONLY source
        of refs for the ProofRecord — NEVER includes raw arg values
        like sink_destination URLs.

        Parameters
        ----------
        source_ref : str
            Source event ID.
        sink_ref : str
            Sink event ID.
        evidence : dict
            May contain ``provenance_path`` (list of event IDs).

        Returns
        -------
        list[str]
            Deduplicated, sorted list of event IDs.
        """
        refs: set[str] = {source_ref, sink_ref}

        path = evidence.get("provenance_path")
        if isinstance(path, list):
            for node in path:
                if isinstance(node, str):
                    refs.add(node)

        return sorted(refs)


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _normalize_evidence(raw: dict[str, Any]) -> dict[str, Any]:
    """Normalize and copy an evidence dict for Finding construction.

    Ensures all expected keys have reasonable defaults.
    Does NOT mutate the input.
    """
    normalized: dict[str, Any] = dict(raw)

    # Ensure provenance_path is a list (or empty list if missing/None)
    if normalized.get("provenance_path") is None:
        normalized["provenance_path"] = []
    elif not isinstance(normalized.get("provenance_path"), list):
        normalized["provenance_path"] = []

    return normalized
