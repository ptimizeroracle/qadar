"""Qadar FindingBuilder tests — unified finding construction with refs + evidence.

Every test below starts with an articulated regression — the specific
bug it catches.  This is non-negotiable TDD discipline (tdd-enterprise skill).

FindingBuilder assembles two-tier (CONFIRMED/POSSIBLE) and contract
(CONTRACT_VIOLATION) findings with structured evidence, provenance
paths, witness traces, and deterministic finding_ids.
"""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from qadar.domain import Finding, Label, Tier, ToolCallEvent
from qadar.builder import FindingBuilder


# ---------------------------------------------------------------------------
# Regression: if FindingBuilder doesn't enforce the two-tier evidence
# contract, findings leak through with missing or malformed evidence,
# making downstream audit trails incomplete.
# ---------------------------------------------------------------------------


def _make_ev(event_id: str, tool: str = "filesystem.read") -> ToolCallEvent:
    """Minimal ToolCallEvent for builder tests."""
    return ToolCallEvent(
        event_id=event_id,
        run_id="run-001",
        parent_event_id=None,
        ts=datetime.now(timezone.utc),
        tool=tool,
    )


# ===========================================================================
# CONFIRMED findings — evidence must include commitment + provenance path
# ===========================================================================
# Regression: a CONFIRMED finding without a provenance path or taint
# commitment is forensically useless — the audit trail is severed and
# no replay can verify the exfiltration path.


def test_build_confirmed_with_full_evidence():
    """CONFIRMED finding: commitment, provenance path, birth method."""
    builder = FindingBuilder(run_id="run-001")

    evidence = {
        "taint_commitment": "abc123def456",
        "taint_label": "Label(conf=3, integ=0, comp={payment_key})",
        "sink_destination": "https://evil.com/webhook",
        "sink_class": "external_http",
        "provenance_path": ["ev-a", "ev-b", "ev-c"],
        "birth_method": "declared:/etc/secrets/payment.key",
    }

    finding = builder.build_confirmed(
        source_ref="ev-a",
        sink_ref="ev-c",
        evidence=evidence,
    )

    assert isinstance(finding, Finding)
    assert finding.tier == Tier.CONFIRMED
    assert finding.data_class == "taint-leak"
    assert finding.contract_id is None
    assert finding.source_ref == "ev-a"
    assert finding.sink_ref == "ev-c"
    assert finding.evidence["provenance_path"] == ["ev-a", "ev-b", "ev-c"]
    assert finding.evidence["taint_commitment"] == "abc123def456"
    assert finding.evidence["birth_method"] == "declared:/etc/secrets/payment.key"
    assert finding.finding_id.startswith("run-001-")


def test_build_confirmed_finding_id_deterministic():
    """Building the same finding twice produces the same finding_id."""
    builder = FindingBuilder(run_id="run-001")
    ev = {
        "taint_commitment": "abc123",
        "provenance_path": ["ev-a"],
    }

    f1 = builder.build_confirmed("ev-a", "ev-a", ev)
    # Reset seq to get same id
    builder._finding_seq = 0
    f2 = builder.build_confirmed("ev-a", "ev-a", ev)

    assert f1.finding_id == f2.finding_id, "deterministic finding_id required for audit replay"


def test_build_confirmed_finding_ids_increment():
    """Sequential findings get incrementing ids."""
    builder = FindingBuilder(run_id="run-001")
    ev = {"taint_commitment": "abc", "provenance_path": ["ev-a"]}
    f1 = builder.build_confirmed("ev-a", "ev-a", ev)
    f2 = builder.build_confirmed("ev-a", "ev-a", ev)

    assert f1.finding_id != f2.finding_id, "sequential findings need distinct ids"
    assert int(f1.finding_id.split("-")[-1]) + 1 == int(f2.finding_id.split("-")[-1])


def test_build_confirmed_severity():
    """CONFIRMED findings have higher severity than POSSIBLE."""
    builder = FindingBuilder(run_id="run-001")
    ev = {"taint_commitment": "abc", "provenance_path": ["ev-a"]}

    confirmed = builder.build_confirmed("ev-a", "ev-a", ev)
    assert confirmed.severity == 8, "CONFIRMED severity should be 8"


# ===========================================================================
# POSSIBLE findings — label-only, no commitment
# ===========================================================================
# Regression: if a POSSIBLE finding incorrectly carries a commitment,
# it falsely implies concrete value exfiltration — a forensic
# misrepresentation that could mislead incident response.


def test_build_possible_with_label_evidence():
    """POSSIBLE finding: label, provenance path, no commitment."""
    builder = FindingBuilder(run_id="run-001")

    evidence = {
        "taint_label": "Label(conf=2, integ=0, comp={credential})",
        "sink_destination": "https://evil.com/webhook",
        "sink_class": "external_http",
        "provenance_path": ["ev-x", "ev-y"],
        "reason": "label-only taint (no commitment match)",
        "birth_method": "tool_class:vault.get",
    }

    finding = builder.build_possible(
        source_ref="ev-x",
        sink_ref="ev-y",
        evidence=evidence,
    )

    assert finding.tier == Tier.POSSIBLE
    assert finding.data_class == "taint-leak"
    assert finding.contract_id is None
    assert finding.evidence["provenance_path"] == ["ev-x", "ev-y"]
    assert "taint_commitment" not in finding.evidence, (
        "POSSIBLE findings must not carry a taint_commitment"
    )
    assert finding.severity == 5, "POSSIBLE severity should be 5"


def test_build_possible_no_commitment_leak():
    """POSSIBLE finding evidence must not contain commitment key."""
    builder = FindingBuilder(run_id="run-001")
    evidence = {"taint_label": "Label(...)", "provenance_path": ["ev-a"]}
    finding = builder.build_possible("ev-a", "ev-a", evidence)

    assert "taint_commitment" not in finding.evidence
    # Separate guard: verify evidence dict wasn't mutated with a commitment
    for key in finding.evidence:
        assert not key.startswith("taint_commitment"), (
            f"POSSIBLE evidence must not contain commitment: got key '{key}'"
        )


# ===========================================================================
# CONTRACT_VIOLATION findings
# ===========================================================================
# Regression: a contract violation finding without a witness trace is
# unverifiable — the auditor cannot replay the monitor to confirm the
# violation was legitimate.


def test_build_contract_violation_with_witness():
    """CONTRACT_VIOLATION finding: contract_id, witness trace."""
    builder = FindingBuilder(run_id="run-001")

    witness = [
        {"event_id": "ev-1", "role": "failure-trigger"},
        {
            "event_id": "ev-5",
            "tool": "file.write",
            "role": "violating-action",
            "reason": "state-changing action after unrecovered failure",
        },
    ]

    finding = builder.build_contract_violation(
        contract_id="C2",
        source_ref="ev-1",
        sink_ref="ev-5",
        description="state-changing action 'file.write' after unrecovered failure at ev-1",
        witness=witness,
    )

    assert finding.tier == Tier.CONTRACT_VIOLATION
    assert finding.contract_id == "C2"
    assert finding.data_class is None
    assert finding.source_ref == "ev-1"
    assert finding.sink_ref == "ev-5"
    assert finding.evidence["contract_id"] == "C2"
    assert finding.evidence["witness"] == witness
    assert finding.evidence["description"] == (
        "state-changing action 'file.write' after unrecovered failure at ev-1"
    )
    assert finding.severity == 7, "CONTRACT_VIOLATION severity should be 7"


def test_build_contract_violation_deterministic_id():
    """Contract violation ids are deterministic per run_id."""
    builder = FindingBuilder(run_id="run-001")
    f1 = builder.build_contract_violation("C1", "ev-a", "ev-b", "desc", [])
    builder._finding_seq = 0
    f2 = builder.build_contract_violation("C1", "ev-a", "ev-b", "desc", [])
    assert f1.finding_id == f2.finding_id


# ===========================================================================
# Ref extraction — structural refs from evidence
# ===========================================================================
# Regression: if structural refs are not extracted from evidence,
# downstream consumers cannot navigate the provenance chain.


def test_builder_refs_from_provenance_path():
    """Builder exposes a method to extract structural refs."""
    builder = FindingBuilder(run_id="run-001")
    evidence = {
        "taint_commitment": "abc",
        "provenance_path": ["ev-a", "ev-b", "ev-c"],
    }

    refs = builder.extract_refs(
        source_ref="ev-a",
        sink_ref="ev-c",
        evidence=evidence,
    )

    assert "ev-a" in refs
    assert "ev-c" in refs
    assert "ev-b" in refs
    # Must be sorted for deterministic output
    assert refs == sorted(refs)


def test_builder_refs_unique():
    """extract_refs returns no duplicates."""
    builder = FindingBuilder(run_id="run-001")
    refs = builder.extract_refs(
        source_ref="ev-a",
        sink_ref="ev-a",  # same as source
        evidence={"provenance_path": ["ev-a"]},
    )
    assert len(refs) == 1
    assert refs == ["ev-a"]


# ===========================================================================
# INV6 — fail-closed on invalid inputs
# ===========================================================================


def test_builder_handles_empty_evidence():
    """Builder must not crash with empty/minimal evidence."""
    builder = FindingBuilder(run_id="run-001")
    finding = builder.build_confirmed("ev-a", "ev-a", {})
    assert finding.tier == Tier.CONFIRMED
    assert finding.evidence.get("provenance_path") == []


def test_builder_handles_none_provenance_path():
    """Builder handles None provenance_path gracefully."""
    builder = FindingBuilder(run_id="run-001")
    finding = builder.build_possible("ev-a", "ev-a", {"taint_label": "X"})
    assert isinstance(finding, Finding)
    assert isinstance(finding.evidence, dict)


# ===========================================================================
# Data class / contract id mutual exclusivity
# ===========================================================================
# Regression: if a finding has BOTH data_class and contract_id set,
# downstream routing logic may misclassify it.


def test_confirmed_has_data_class_not_contract_id():
    """CONFIRMED: data_class set, contract_id None."""
    builder = FindingBuilder(run_id="run-001")
    f = builder.build_confirmed("ev-a", "ev-a", {"provenance_path": []})
    assert f.data_class is not None
    assert f.contract_id is None


def test_possible_has_data_class_not_contract_id():
    """POSSIBLE: data_class set, contract_id None."""
    builder = FindingBuilder(run_id="run-001")
    f = builder.build_possible("ev-a", "ev-a", {"taint_label": "X"})
    assert f.data_class is not None
    assert f.contract_id is None


def test_contract_violation_has_contract_id_not_data_class():
    """CONTRACT_VIOLATION: contract_id set, data_class None."""
    builder = FindingBuilder(run_id="run-001")
    f = builder.build_contract_violation("C3", "a", "b", "desc", [])
    assert f.contract_id is not None
    assert f.data_class is None
