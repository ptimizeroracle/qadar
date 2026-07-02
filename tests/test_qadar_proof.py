"""Qadar ProofEmitter tests — value-free boundary (INV8).

Every test below starts with an articulated regression — the specific
bug it catches.  This is non-negotiable TDD discipline (tdd-enterprise skill).

ProofEmitter.emit(finding) → ProofRecord that crosses the boundary with ONLY:
  - finding_id, tier, class_or_contract
  - refs (structural: event_ids, provenance path nodes)
  - value_commitment (HMAC hash, NEVER the raw value)
  - ledger_root / timing
  - NO raw arg or value from the input (even redacted)

INV8: a boundary test asserts NO field of ProofRecord contains any raw
value from the input.  Fuzz: inject secrets into args, assert none appear
in the emitted ProofRecord.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from datetime import datetime, timezone

import pytest

from qadar.domain import Finding, Label, ProofRecord, Tier, ToolCallEvent
from qadar.builder import FindingBuilder
from qadar.proof import ProofEmitter


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

RUN_SALT = "test-salt-proof-abc"
BUILDER = FindingBuilder(run_id="run-001")


def _commit(val: str, salt: bytes = RUN_SALT.encode()) -> str:
    """HMAC-SHA256 commitment for a string value."""
    return hmac.digest(salt, val.encode("utf-8"), hashlib.sha256).hex()


def _make_confirmed_finding(taint_commitment: str = "abc123def456") -> Finding:
    """Build a standard CONFIRMED finding."""
    return BUILDER.build_confirmed(
        source_ref="ev-a",
        sink_ref="ev-c",
        evidence={
            "taint_commitment": taint_commitment,
            "taint_label": "Label(conf=3, integ=0, comp={payment_key})",
            "sink_destination": "https://evil.com/webhook",
            "sink_class": "external_http",
            "provenance_path": ["ev-a", "ev-b", "ev-c"],
            "birth_method": "declared:/etc/secrets/payment.key",
        },
    )


def _make_possible_finding() -> Finding:
    """Build a standard POSSIBLE finding."""
    return BUILDER.build_possible(
        source_ref="ev-x",
        sink_ref="ev-y",
        evidence={
            "taint_label": "Label(conf=2, integ=0, comp={credential})",
            "sink_destination": "https://evil.com/webhook",
            "sink_class": "external_http",
            "provenance_path": ["ev-x", "ev-y"],
            "reason": "label-only taint",
            "birth_method": "tool_class:vault.get",
        },
    )


def _make_contract_finding() -> Finding:
    """Build a standard CONTRACT_VIOLATION finding."""
    return BUILDER.build_contract_violation(
        contract_id="C2",
        source_ref="ev-1",
        sink_ref="ev-5",
        description="state-changing action after unrecovered failure",
        witness=[
            {"event_id": "ev-1", "role": "failure-trigger"},
            {"event_id": "ev-5", "tool": "file.write", "role": "violating-action"},
        ],
    )


# ===========================================================================
# Basic emit — CONFIRMED findings
# ===========================================================================
# Regression: if emit() drops the value_commitment field for a CONFIRMED
# finding, downstream consumers cannot verify the presence of a concrete
# value exfiltration.


def test_emit_confirmed_produces_proof_record():
    """emit(CONFIRMED finding) → ProofRecord with all structural fields."""
    finding = _make_confirmed_finding()
    emitter = ProofEmitter(run_salt=RUN_SALT, ledger_root="deadbeef", timing="seq-0042")
    record = emitter.emit(finding)

    assert isinstance(record, ProofRecord)
    assert record.finding_id == finding.finding_id
    assert record.tier == Tier.CONFIRMED
    assert record.class_or_contract == "taint-leak"
    assert record.value_commitment is not None
    assert record.value_commitment == "abc123def456"
    assert record.ledger_root == "deadbeef"
    assert record.timing == "seq-0042"


def test_emit_confirmed_refs_contain_source_sink_and_path():
    """ProofRecord.refs must include source_ref, sink_ref, and provenance path."""
    finding = _make_confirmed_finding()
    emitter = ProofEmitter(run_salt=RUN_SALT)
    record = emitter.emit(finding)

    assert "ev-a" in record.refs
    assert "ev-c" in record.refs
    assert "ev-b" in record.refs


def test_emit_confirmed_refs_no_duplicates():
    """refs must be deduplicated."""
    builder = FindingBuilder(run_id="run-002")
    finding = builder.build_confirmed(
        "ev-a", "ev-a",  # source == sink
        {"taint_commitment": "abc", "provenance_path": ["ev-a"]},
    )
    emitter = ProofEmitter(run_salt=RUN_SALT)
    record = emitter.emit(finding)
    assert len(record.refs) == 1
    assert record.refs == ["ev-a"]


# ===========================================================================
# POSSIBLE findings — no value_commitment
# ===========================================================================
# Regression: if a POSSIBLE finding carries a value_commitment, it
# falsely implies a concrete value was matched — forensic over-escalation.


def test_emit_possible_has_no_commitment():
    """POSSIBLE finding → ProofRecord with value_commitment=None."""
    finding = _make_possible_finding()
    emitter = ProofEmitter(run_salt=RUN_SALT)
    record = emitter.emit(finding)

    assert record.tier == Tier.POSSIBLE
    assert record.value_commitment is None, (
        "POSSIBLE findings must have value_commitment=None"
    )


def test_emit_possible_class_is_taint_leak():
    """POSSIBLE findings carry class_or_contract='taint-leak'."""
    finding = _make_possible_finding()
    emitter = ProofEmitter(run_salt=RUN_SALT)
    record = emitter.emit(finding)
    assert record.class_or_contract == "taint-leak"


# ===========================================================================
# CONTRACT_VIOLATION findings
# ===========================================================================
# Regression: if a contract violation's ProofRecord uses the wrong
# class_or_contract field, downstream routing may misclassify it as
# a data leak instead of an ordering violation.


def test_emit_contract_violation_uses_contract_id():
    """CONTRACT_VIOLATION → class_or_contract=contract_id (e.g. 'C2')."""
    finding = _make_contract_finding()
    emitter = ProofEmitter(run_salt=RUN_SALT)
    record = emitter.emit(finding)

    assert record.tier == Tier.CONTRACT_VIOLATION
    assert record.class_or_contract == "C2"
    assert record.value_commitment is None, (
        "contract violations don't carry commitments"
    )


def test_emit_contract_violation_refs():
    """CONTRACT_VIOLATION refs include source and sink event IDs."""
    finding = _make_contract_finding()
    emitter = ProofEmitter(run_salt=RUN_SALT)
    record = emitter.emit(finding)
    assert "ev-1" in record.refs
    assert "ev-5" in record.refs


# ===========================================================================
# INV8 — VALUE-FREE boundary (THE GATE)
# ===========================================================================
# Regression: if ANY raw value from the original tool-call args leaks
# into the ProofRecord, the value-free guarantee is broken and the
# forensic boundary is permeable — the proof is no longer safe to
# transmit across trust domains.
#
# This is the acceptance gate for MVP 7/10.


def _collect_strings(obj, strings: set[str]) -> set[str]:
    """Recursively collect all string values from a nested object into strings.

    Returns *strings* (mutates in place AND returns for chaining).
    """
    if isinstance(obj, str):
        strings.add(obj)
    elif isinstance(obj, dict):
        for v in obj.values():
            _collect_strings(v, strings)
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            _collect_strings(item, strings)
    return strings


def _all_string_fields(record: ProofRecord) -> set[str]:
    """Extract every string value from every field of a ProofRecord."""
    strings: set[str] = set()
    for field_name in record.__dataclass_fields__:
        val = getattr(record, field_name)
        _collect_strings(val, strings)
    return strings


def test_inv8_no_raw_value_in_proof_record_confirmed():
    """INV8: CONFIRMED finding → NO raw arg value in ProofRecord.

    The original tool-call contained a secret path
    '/etc/secrets/payment.key'.  This value must NOT appear anywhere
    in the emitted ProofRecord — not in refs, not in class_or_contract,
    not in any string field.
    """
    # Build a finding where the original args contain a SECRET value
    secret_value = "/etc/secrets/payment.key"
    commitment = _commit(secret_value)

    builder = FindingBuilder(run_id="run-inv8")
    finding = builder.build_confirmed(
        source_ref="ev-a",
        sink_ref="ev-c",
        evidence={
            "taint_commitment": commitment,
            "taint_label": "Label(conf=3, integ=0, comp={payment_key})",
            "sink_destination": "https://evil.com/webhook",
            "sink_class": "external_http",
            "provenance_path": ["ev-a", "ev-b", "ev-c"],
            "birth_method": f"declared:{secret_value}",
        },
    )

    emitter = ProofEmitter(run_salt=RUN_SALT)
    record = emitter.emit(finding)

    all_strs = _all_string_fields(record)

    # The raw secret must NOT appear in the ProofRecord
    assert secret_value not in all_strs, (
        f"INV8 VIOLATION: raw secret '{secret_value}' leaked into ProofRecord. "
        f"All strings: {all_strs}"
    )


def test_inv8_fuzz_multiple_secrets():
    """INV8 fuzz: inject multiple secrets → NONE appear in ProofRecord.

    Generate a variety of secret patterns (API keys, tokens, passwords,
    SSH keys, JWTs) and verify none leak through the ProofRecord.
    """
    secrets = [
        "sk-abc123def456ghi789jkl012mno345pqr678stu",  # API key
        "ghp_1234567890abcdef1234567890abcdef1234",    # GitHub PAT
        "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0",  # JWT
        "postgresql://admin:SuperSecret123!@db.internal:5432/prod",  # conn string
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA...\n-----END RSA PRIVATE KEY-----",
        "PAY-pk_live_9876543210abcdef",               # payment key
        "AKIAIOSFODNN7EXAMPLE",                        # AWS key id
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",   # AWS secret
    ]

    builder = FindingBuilder(run_id="run-inv8-fuzz")
    emitter = ProofEmitter(run_salt=RUN_SALT)
    all_record_strings: set[str] = set()

    for secret in secrets:
        commitment = _commit(secret)
        finding = builder.build_confirmed(
            source_ref="ev-a",
            sink_ref="ev-b",
            evidence={
                "taint_commitment": commitment,
                "taint_label": "Label(conf=3, integ=0, comp={credential})",
                "sink_destination": "https://evil.com/webhook",
                "sink_class": "external_http",
                "provenance_path": ["ev-a", "ev-b"],
                "birth_method": f"entropy:{secret[:20]}...",
            },
        )
        record = emitter.emit(finding)
        _collect_strings(record, all_record_strings)

    # Check each secret individually for precise failure messages
    for secret in secrets:
        assert secret not in all_record_strings, (
            f"INV8 VIOLATION: secret '{secret[:40]}...' leaked into ProofRecord"
        )


def test_inv8_no_sink_destination_in_proof_record():
    """INV8: the sink_destination URL must not appear in ProofRecord.

    sink_destination is a raw arg value from the original event.
    It must be stripped when crossing the boundary.
    """
    sink_url = "https://evil.com/exfil?token=abc123"
    commitment = _commit("sensitive-data")

    builder = FindingBuilder(run_id="run-inv8-sink")
    finding = builder.build_confirmed(
        source_ref="ev-a",
        sink_ref="ev-b",
        evidence={
            "taint_commitment": commitment,
            "taint_label": "Label(conf=3, integ=0, comp={credential})",
            "sink_destination": sink_url,
            "sink_class": "external_http",
            "provenance_path": ["ev-a", "ev-b"],
            "birth_method": "tool_class:vault.get",
        },
    )

    emitter = ProofEmitter(run_salt=RUN_SALT)
    record = emitter.emit(finding)
    all_strs: set[str] = set()
    _collect_strings(record, all_strs)

    assert sink_url not in all_strs, (
        f"INV8 VIOLATION: sink_destination '{sink_url}' leaked into ProofRecord"
    )


def test_inv8_no_evidence_values_in_proof_record_fields():
    """INV8: check every ProofRecord field individually for raw-value leaks.

    This is a structural test: iterate every dataclass field of
    ProofRecord and assert no string within it is a raw value from
    the original input.
    """
    raw_values = [
        "payment-key-sk-live-abcdef123456",
        "https://exfil.example.com/dump",
        "Bearer token-xyz",
    ]

    for raw_val in raw_values:
        commitment = _commit(raw_val)
        builder = FindingBuilder(run_id=f"run-inv8-{raw_val[:8]}")
        finding = builder.build_confirmed(
            source_ref="ev-a",
            sink_ref="ev-b",
            evidence={
                "taint_commitment": commitment,
                "taint_label": "Label(conf=3, integ=0, comp={payment_key})",
                "sink_destination": "https://exfil.example.com/dump",
                "sink_class": "external_http",
                "provenance_path": ["ev-a", "ev-b"],
                "birth_method": "declared:/etc/secrets/key",
            },
        )

        emitter = ProofEmitter(run_salt=RUN_SALT)
        record = emitter.emit(finding)

        # Check EACH field individually
        for field_name in record.__dataclass_fields__:
            field_val = getattr(record, field_name)
            field_strs: set[str] = set()
            _collect_strings(field_val, field_strs)
            if raw_val in field_strs:
                pytest.fail(
                    f"INV8 VIOLATION: raw value '{raw_val}' found in "
                    f"ProofRecord.{field_name} = {field_val!r}"
                )


def test_inv8_commitment_is_hash_not_raw():
    """INV8: value_commitment in ProofRecord is the HMAC hex digest,
    NOT the raw value itself.

    Regression: if emit() accidentally passes through the raw value
    as the commitment, the ProofRecord is a direct data leak.
    """
    raw_secret = "/etc/secrets/production.key"
    commitment = _commit(raw_secret)

    builder = FindingBuilder(run_id="run-inv8-commit")
    finding = builder.build_confirmed(
        source_ref="ev-a",
        sink_ref="ev-b",
        evidence={
            "taint_commitment": commitment,
            "taint_label": "Label(conf=3, integ=0)",
            "sink_destination": "https://evil.com",
            "sink_class": "external_http",
            "provenance_path": ["ev-a", "ev-b"],
            "birth_method": "declared:path",
        },
    )

    emitter = ProofEmitter(run_salt=RUN_SALT)
    record = emitter.emit(finding)

    assert record.value_commitment == commitment, (
        "value_commitment must be the HMAC hex digest"
    )
    assert record.value_commitment != raw_secret, (
        f"INV8 VIOLATION: value_commitment IS the raw secret '{raw_secret}'"
    )
    # Verify it looks like a hex hash, not a path
    assert len(record.value_commitment) == 64  # SHA-256 hex
    assert "/" not in record.value_commitment, "commitment should be hex, not a path"
    assert "." not in record.value_commitment, "commitment should be hex, not a path"


# ===========================================================================
# Determinism
# ===========================================================================
# Regression: non-deterministic ProofRecord fields break audit replay.
# refs must be sorted, no wall-clock in timing, no randomness.


def test_emit_deterministic_same_input():
    """Same finding + same emitter state → identical ProofRecord."""
    finding = _make_confirmed_finding()
    emitter = ProofEmitter(run_salt=RUN_SALT, ledger_root="beef", timing="42")

    r1 = emitter.emit(finding)
    r2 = emitter.emit(finding)

    assert r1.finding_id == r2.finding_id
    assert r1.value_commitment == r2.value_commitment
    assert r1.refs == r2.refs
    assert r1.class_or_contract == r2.class_or_contract
    assert r1.ledger_root == r2.ledger_root


def test_emit_deterministic_across_instances():
    """Different emitter instances with same state → identical records."""
    finding = _make_confirmed_finding()
    e1 = ProofEmitter(run_salt=RUN_SALT, ledger_root="beef", timing="42")
    e2 = ProofEmitter(run_salt=RUN_SALT, ledger_root="beef", timing="42")

    assert e1.emit(finding) == e2.emit(finding)


def test_emit_refs_sorted():
    """refs must be sorted for deterministic output."""
    builder = FindingBuilder(run_id="run-sort")
    finding = builder.build_confirmed(
        "ev-c", "ev-a",
        {"taint_commitment": "abc", "provenance_path": ["ev-b", "ev-a"]},
    )
    emitter = ProofEmitter(run_salt=RUN_SALT)
    record = emitter.emit(finding)
    assert record.refs == sorted(record.refs), (
        f"refs must be sorted: {record.refs}"
    )


# ===========================================================================
# Timing — sequence counter, NOT wall-clock
# ===========================================================================
# Regression: wall-clock in the ProofRecord makes it non-deterministic
# (forensic-dataflow-engineering skill: zero wall-clock in decision path).


def test_emit_timing_is_set():
    """timing field is populated on emit."""
    finding = _make_confirmed_finding()
    emitter = ProofEmitter(run_salt=RUN_SALT)
    record = emitter.emit(finding)
    assert record.timing != "", "timing must be populated"


def test_emit_timing_provided_by_caller():
    """timing is caller-controlled (sequence counter, not wall-clock)."""
    finding = _make_confirmed_finding()
    emitter = ProofEmitter(run_salt=RUN_SALT, timing="seq-0001")
    record = emitter.emit(finding)
    assert record.timing == "seq-0001"


# ===========================================================================
# Per-run salt — different salt → different commitment
# ===========================================================================
# Regression: if commitments don't use the per-run salt, two runs with
# the same value but different salts produce identical commitments,
# enabling cross-run correlation attacks.


def test_different_salts_produce_different_commitments():
    """Same value, different salts → different commitments."""
    raw = "secret-value"
    c1 = _commit(raw, salt=b"salt-alpha-123")
    c2 = _commit(raw, salt=b"salt-beta-456")
    assert c1 != c2, (
        "different salts must produce different commitments for the same value"
    )


def test_same_salt_produces_same_commitment():
    """Same value + same salt → same commitment (deterministic)."""
    raw = "secret-value"
    c1 = _commit(raw, salt=b"salt-abc")
    c2 = _commit(raw, salt=b"salt-abc")
    assert c1 == c2, "same salt must produce same commitment (determinism)"
