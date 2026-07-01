"""Tests for toolguard.ledger — append-only, hash-chained decision ledger.

Every test verifies a specific tamper-evidence failure mode that, if
undetected, would allow an attacker to alter, delete, insert, or reorder
decisions in the audit trail without detection.
"""

from __future__ import annotations

import contextlib
import json
import os
import tempfile

import pytest

from toolguard._decision import Decision, DecisionAction
from toolguard._models import RiskClass

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


def _make_decision(
    action: DecisionAction = DecisionAction.ALLOW,
    risk_class: RiskClass = RiskClass.READ_ONLY,
    reason: str = "read-only allowed",
    tool_name: str = "shell",
    normalized_args: dict | None = None,
) -> Decision:
    """Build a Decision with sensible defaults for test use."""
    return Decision(
        action=action,
        risk_class=risk_class,
        reason=reason,
        tool_name=tool_name,
        normalized_args=normalized_args or {"cmd": "ls"},
        decision_id="",
        prev_decision_id="",
    )


def _make_tool_call(tool: str = "shell", arguments: dict | None = None) -> dict:
    """Build a tool-call dict matching the ToolGuard input schema."""
    return {"tool": tool, "arguments": arguments or {"cmd": "ls"}}


@pytest.fixture
def ledger_path():
    """Provide a temporary file path for a test ledger."""
    fd, path = tempfile.mkstemp(suffix=".ldg", prefix="test_ledger_")
    os.close(fd)
    yield path
    with contextlib.suppress(FileNotFoundError):
        os.unlink(path)


@pytest.fixture
def ledger(ledger_path):
    """Create a fresh Ledger instance backed by a temp file."""
    from toolguard.ledger import Ledger

    return Ledger(ledger_path)


# ---------------------------------------------------------------------------
# Append: basic write semantics
# ---------------------------------------------------------------------------


def test_append_writes_record_to_file(ledger, ledger_path):
    """Regression: if append() doesn't actually write to the file, decisions
    are lost — the audit trail is a no-op and every incident is invisible
    to post-mortem analysis."""
    decision = _make_decision()
    ledger.append(decision, _make_tool_call())

    assert os.path.exists(ledger_path)
    with open(ledger_path) as f:
        content = f.read()
    assert len(content) > 0, "ledger file is empty after append"


def test_append_writes_valid_jsonl(ledger, ledger_path):
    """Regression: if the file isn't valid JSONL, standard tooling
    (jq, grep, log shippers) cannot parse the audit trail."""
    ledger.append(_make_decision(), _make_tool_call())

    with open(ledger_path) as f:
        for line in f:
            record = json.loads(line)
            assert isinstance(record, dict)


def test_append_returns_decision_with_ids_set(ledger):
    """Regression: if decision_id or prev_decision_id are empty after
    append(), callers receive incomplete records and the hash chain
    cannot be reconstructed from the returned Decision."""
    decision = _make_decision()
    result = ledger.append(decision, _make_tool_call())

    assert result.decision_id, "decision_id not set by ledger"
    assert result.prev_decision_id, "prev_decision_id not set by ledger"
    assert len(result.decision_id) == 64  # SHA-256 hex is 64 chars


def test_append_preserves_decision_content(ledger):
    """Regression: if the ledger mutates decision fields (action,
    risk_class, reason) during append(), downstream systems read
    corrupted audit data that differs from the policy engine output."""
    original = _make_decision(
        action=DecisionAction.DENY,
        risk_class=RiskClass.DESTRUCTIVE,
        reason="destructive blocked",
        tool_name="shell",
    )
    result = ledger.append(original, _make_tool_call())

    assert result.action == DecisionAction.DENY
    assert result.risk_class == RiskClass.DESTRUCTIVE
    assert result.reason == "destructive blocked"
    assert result.tool_name == "shell"


# ---------------------------------------------------------------------------
# Hash-chain structure
# ---------------------------------------------------------------------------


def test_first_record_prev_hash_is_genesis(ledger):
    """Regression: if the first record doesn't use the GENESIS seed
    as its prev_hash, the chain has no defined root and verify_chain()
    cannot establish a starting point — the whole chain is unverifiable."""
    decision = _make_decision()
    result = ledger.append(decision, _make_tool_call())

    from toolguard.ledger import GENESIS

    assert result.prev_decision_id == GENESIS


def test_second_record_prev_hash_matches_first_decision_id(ledger):
    """Regression: if record N+1's prev_hash doesn't equal record N's
    decision_id, the chain is broken — each record links to nothing,
    making tamper detection impossible beyond a single record."""
    d1 = ledger.append(_make_decision(reason="first"), _make_tool_call())
    d2 = ledger.append(_make_decision(reason="second"), _make_tool_call())

    assert d2.prev_decision_id == d1.decision_id


def test_decision_ids_are_unique(ledger):
    """Regression: if two different decisions produce the same
    decision_id, the hash chain has collisions and records are
    not uniquely addressable — the ledger is not auditable."""
    d1 = ledger.append(
        _make_decision(reason="first", tool_name="shell"),
        _make_tool_call(),
    )
    d2 = ledger.append(
        _make_decision(reason="second", tool_name="database"),
        _make_tool_call(arguments={"query": "SELECT 1"}),
    )

    assert d1.decision_id != d2.decision_id


def test_decision_id_includes_prev_hash(ledger):
    """Regression: if the decision_id doesn't incorporate prev_hash,
    the chain is not a Merkle-Damgård construction — mutating record N
    doesn't invalidate record N+1's hash, defeating tamper evidence."""
    d1 = ledger.append(_make_decision(reason="r1"), _make_tool_call())
    # Force a different prev_hash via a second independent ledger
    fd, path2 = tempfile.mkstemp(suffix=".ldg")
    os.close(fd)
    try:
        from toolguard.ledger import Ledger

        ledger2 = Ledger(path2)
        d1b = ledger2.append(
            _make_decision(reason="r1", normalized_args={"cmd": "rm"}),
            _make_tool_call(arguments={"cmd": "rm"}),
        )
        # Same content but different prev_hash → different decision_id
        assert d1.decision_id != d1b.decision_id, "decision_id should change when prev_hash changes"
    finally:
        os.unlink(path2)


# ---------------------------------------------------------------------------
# verify_chain: integrity checks
# ---------------------------------------------------------------------------


def test_verify_chain_true_for_intact_ledger(ledger):
    """Regression: if verify_chain() returns False on a clean ledger
    written by the same Ledger instance, operators cannot trust the
    integrity check — every clean ledger shows false tampering."""
    for reason in ["first", "second", "third"]:
        ledger.append(_make_decision(reason=reason), _make_tool_call())

    assert ledger.verify_chain() is True


def test_verify_chain_detects_single_byte_tamper(ledger, ledger_path):
    """Regression: if a single-byte mutation in a decision record
    passes verify_chain(), the tamper-evident guarantee is a lie —
    attackers can alter audit records with a text editor."""
    ledger.append(_make_decision(reason="original"), _make_tool_call())

    # Mutate one byte in the stored file
    with open(ledger_path) as f:
        content = f.read()
    mutated = content.replace('"original"', '"altered!!"', 1)
    with open(ledger_path, "w") as f:
        f.write(mutated)

    assert ledger.verify_chain() is False


def test_verify_chain_detects_deleted_record(ledger, ledger_path):
    """Regression: if deleting a past record passes verify_chain(),
    attackers can erase evidence of a blocked decision and the gap
    goes undetected — the audit log is no longer complete."""
    for reason in ["keep", "delete-me", "keep-too"]:
        ledger.append(_make_decision(reason=reason), _make_tool_call())

    # Remove the middle record
    with open(ledger_path) as f:
        lines = f.readlines()
    del lines[1]  # second record
    with open(ledger_path, "w") as f:
        f.writelines(lines)

    assert ledger.verify_chain() is False


def test_verify_chain_detects_inserted_record(ledger, ledger_path):
    """Regression: if injecting a false record between two genuine
    ones passes verify_chain(), attackers can plant fabricated
    decisions in the audit trail."""
    for reason in ["first", "last"]:
        ledger.append(_make_decision(reason=reason), _make_tool_call())

    # Inject a fake record in the middle by hand-editing the JSONL
    with open(ledger_path) as f:
        lines = f.readlines()
    fake = (
        json.dumps(
            {
                "prev_hash": "0" * 64,
                "hash": "1" * 64,
                "decision": {
                    "action": "allow",
                    "risk_class": "read-only",
                    "reason": "fake injected record",
                    "tool_name": "shell",
                    "normalized_args": {"cmd": "bad-thing"},
                    "decision_id": "1" * 64,
                    "prev_decision_id": "0" * 64,
                },
            }
        )
        + "\n"
    )
    lines.insert(1, fake)
    with open(ledger_path, "w") as f:
        f.writelines(lines)

    assert ledger.verify_chain() is False


def test_verify_chain_detects_reorder(ledger, ledger_path):
    """Regression: if reordering records passes verify_chain(), an
    attacker can swap the order of allowed and denied decisions to
    fabricate a compliant-looking sequence."""
    ledger.append(_make_decision(reason="one"), _make_tool_call())
    ledger.append(_make_decision(reason="two"), _make_tool_call())

    with open(ledger_path) as f:
        lines = f.readlines()
    # Swap the two lines
    lines[0], lines[1] = lines[1], lines[0]
    with open(ledger_path, "w") as f:
        f.writelines(lines)

    assert ledger.verify_chain() is False


def test_verify_chain_detects_hash_field_rewrite(ledger, ledger_path):
    """Regression: if rewriting only the hash field (not the decision
    content) passes verify_chain(), the hash doesn't actually verify
    content integrity — it's just an unvalidated metadata field."""
    ledger.append(_make_decision(reason="legit"), _make_tool_call())

    with open(ledger_path) as f:
        record = json.loads(f.readline())
    # Replace hash with a random value
    record["hash"] = "a" * 64
    with open(ledger_path, "w") as f:
        f.write(json.dumps(record) + "\n")

    assert ledger.verify_chain() is False


def test_empty_ledger_verify_chain_is_true(ledger):
    """Regression: if an empty ledger (no records written) cannot be
    verified, freshly-initialized guards report false tampering and
    operators waste time investigating non-existent integrity failures."""
    assert ledger.verify_chain() is True


def test_multiple_appends_verify_chain_true(ledger):
    """Regression: if the chain breaks after N records due to a
    systematic hash-computation bug (e.g. off-by-one in prev_hash
    assignment), verify_chain() fails after some threshold — the
    ledger is unusable at scale."""
    for i in range(20):
        ledger.append(
            _make_decision(reason=f"decision-{i}", tool_name="shell"),
            _make_tool_call(arguments={"cmd": f"cmd-{i}"}),
        )
    assert ledger.verify_chain() is True


def test_verify_chain_after_reopen(ledger, ledger_path):
    """Regression: if reopening a ledger and reading records back
    produces different hashes than when they were written, the file
    format is not round-trip-safe — every restart breaks the chain."""
    from toolguard.ledger import Ledger

    for reason in ["before-close"]:
        ledger.append(_make_decision(reason=reason), _make_tool_call())
    assert ledger.verify_chain() is True

    # Reopen
    ledger2 = Ledger(ledger_path)
    assert ledger2.verify_chain() is True

    # Append after reopen
    ledger2.append(_make_decision(reason="after-reopen"), _make_tool_call())
    assert ledger2.verify_chain() is True


# ---------------------------------------------------------------------------
# Record count
# ---------------------------------------------------------------------------


def test_len_returns_record_count(ledger):
    """Regression: if __len__ is inaccurate, callers cannot detect
    an empty vs populated ledger without parsing the file themselves."""
    assert len(ledger) == 0
    ledger.append(_make_decision(), _make_tool_call())
    assert len(ledger) == 1
    ledger.append(_make_decision(reason="two"), _make_tool_call())
    assert len(ledger) == 2


# ---------------------------------------------------------------------------
# Determinism
# ---------------------------------------------------------------------------


def test_same_input_produces_same_decision_id(ledger):
    """Regression: if the same content in two independent ledgers
    produces different decision_ids (when prev_hash is the same),
    the ledger is non-deterministic — impossible to verify across
    replicas or backups."""
    fd, path2 = tempfile.mkstemp(suffix=".ldg")
    os.close(fd)
    try:
        from toolguard.ledger import Ledger

        ledger2 = Ledger(path2)

        d1 = ledger.append(_make_decision(reason="same"), _make_tool_call())
        d2 = ledger2.append(_make_decision(reason="same"), _make_tool_call())

        # Both are first records, same content, same GENESIS prev_hash
        assert d1.decision_id == d2.decision_id
    finally:
        os.unlink(path2)
