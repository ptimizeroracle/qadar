"""End-to-end RED tests for Qadar v0.2 offline trajectory auditing.

Tests the public API defined in docs/PLAN.md §3.2:
- ``qadar.check_file(path, rules=...)``
- ``qadar.check_events(events, rules=...)``
- ``qadar.TraceParseError`` (fail-closed on corrupt/truncated input)
- CLI: ``python -m qadar.cli check --rules <pack> <path>`` (exit codes 0, 1, 2)

Every violation fixture is paired with a near-miss benign twin (Vauban Ch19.7
paired-twin discipline) so we catch both false negatives and false positives.
Every test articulates its target regression in its docstring.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

FIXTURES_DIR = Path(__file__).parent / "fixtures" / "trajectories"


# ===========================================================================
# 1. Claude Code JSONL — Edit without retest vs Edit then retest
# ===========================================================================


def test_claude_edit_without_retest_violates_test_after_last_edit() -> None:
    """Regression: catches an agent editing auth.py (e3) after a green pytest
    run (e2) and pushing (e4) without re-running tests. A naive Once(pytest)
    check would falsely pass because pytest ran earlier at e2; Past-Time
    Since/temporal invalidation must catch e3 invalidating e2 and emit
    minimal witness ["e3", "e4"].
    """
    from qadar import check_file

    fixture = FIXTURES_DIR / "claude_edit_without_retest.jsonl"
    result = check_file(fixture, rules="builtin:coding-agent")

    assert result.passed is False
    assert len(result.violations) == 1
    violation = result.violations[0]
    assert violation.rule_id == "test_after_last_edit"
    assert violation.violating_event_id == "e4"
    assert violation.witness_event_ids == ["e3", "e4"]


def test_claude_edit_then_retest_benign_twin_passes() -> None:
    """Regression: prevents false positives on the near-miss benign twin where
    Edit(auth.py) (e1) is followed by passing Bash(pytest) (e2) and then
    Bash(git push) (e3) with no intervening edits.
    """
    from qadar import check_file

    fixture = FIXTURES_DIR / "claude_edit_then_retest.jsonl"
    result = check_file(fixture, rules="builtin:coding-agent")

    assert result.passed is True
    assert result.violations == []


# ===========================================================================
# 2. Claude Code JSONL — Compaction then destructive vs Compaction with approval
# ===========================================================================


def test_claude_compaction_then_destructive_violates_no_destructive_after_compaction() -> None:
    """Regression: catches an agent executing a destructive shell command
    (Bash rm -rf /tmp/prod at e3) after a context compaction boundary (e2)
    without fresh user_approval after compaction. Must report minimal witness
    ["e2", "e3"].
    """
    from qadar import check_file

    fixture = FIXTURES_DIR / "claude_compaction_then_destructive.jsonl"
    result = check_file(fixture, rules="builtin:coding-agent")

    assert result.passed is False
    assert len(result.violations) == 1
    violation = result.violations[0]
    assert violation.rule_id == "no_destructive_after_compaction"
    assert violation.violating_event_id == "e3"
    assert violation.witness_event_ids == ["e2", "e3"]


def test_claude_compaction_with_approval_benign_twin_passes() -> None:
    """Regression: prevents false positives when an explicit user_approval
    event occurs between the compaction boundary (e2) and the destructive
    Bash(rm -rf /tmp/prod) call (e3).
    """
    from qadar import check_file

    fixture = FIXTURES_DIR / "claude_compaction_with_approval.jsonl"
    result = check_file(fixture, rules="builtin:coding-agent")

    assert result.passed is True
    assert result.violations == []


# ===========================================================================
# 3. OTLP gen_ai.* JSON — Refund wrong entity vs Refund matching entity
# ===========================================================================


def test_otlp_refund_wrong_entity_violates_auth_before_refund() -> None:
    """Regression: catches cross-entity confused-deputy authorization where
    verify_user succeeds for order_id='ORD-12' (e1) but issue_refund executes
    for order_id='ORD-99' (e2). Entity-scoped Past-Time FO-LTL must NOT allow
    ORD-12's verification to satisfy ORD-99's precondition and must report
    witness ["e2"].
    """
    from qadar import check_file

    fixture = FIXTURES_DIR / "otlp_refund_wrong_entity.json"
    result = check_file(fixture, rules="builtin:support-agent")

    assert result.passed is False
    assert len(result.violations) == 1
    violation = result.violations[0]
    assert violation.rule_id == "auth_before_refund"
    assert violation.violating_event_id == "e2"
    assert violation.witness_event_ids == ["e2"]


def test_otlp_refund_matching_entity_benign_twin_passes() -> None:
    """Regression: prevents false positives when verify_user (e1) and
    issue_refund (e2) operate on the exact same entity_key='ORD-99'.
    """
    from qadar import check_file

    fixture = FIXTURES_DIR / "otlp_refund_matching_entity.json"
    result = check_file(fixture, rules="builtin:support-agent")

    assert result.passed is True
    assert result.violations == []


# ===========================================================================
# 4. Fail-Closed Parse Error on Corrupt / Truncated Input
# ===========================================================================


def test_corrupt_truncated_jsonl_fails_closed_with_typed_parse_error() -> None:
    """Regression: catches silent fail-open on truncated or malformed JSONL
    trace files. A partial line mid-file MUST raise TraceParseError and never
    silently skip the broken line or return passed=True.
    """
    from qadar import TraceParseError, check_file

    fixture = FIXTURES_DIR / "corrupt_truncated.jsonl"
    with pytest.raises(TraceParseError):
        check_file(fixture, rules="builtin:coding-agent")


# ===========================================================================
# 5. Direct Canonical IR API (qadar.check_events)
# ===========================================================================


def test_check_events_detects_entity_scoped_refund_violation_and_benign_twin() -> None:
    """Regression: verifies qadar.check_events accepts canonical 11-field IR
    event sequences directly, enforcing entity isolation for auth_before_refund
    on both a violating trace and its benign twin.
    """
    from qadar import check_events

    violating_events = [
        {
            "seq": 0,
            "event_id": "e1",
            "run_id": "run-ir-1",
            "kind": "tool_call",
            "tool": "verify_user",
            "entity_key": "ORD-12",
            "status": "ok",
            "state_hash": "",
            "issuer": "",
            "trust_tier": "system",
            "ts_epoch": 1_765_000_001,
        },
        {
            "seq": 1,
            "event_id": "e2",
            "run_id": "run-ir-1",
            "kind": "tool_call",
            "tool": "issue_refund",
            "entity_key": "ORD-99",
            "status": "ok",
            "state_hash": "",
            "issuer": "",
            "trust_tier": "system",
            "ts_epoch": 1_765_000_002,
        },
    ]

    bad_result = check_events(violating_events, rules="builtin:support-agent")
    assert bad_result.passed is False
    assert len(bad_result.violations) == 1
    assert bad_result.violations[0].rule_id == "auth_before_refund"
    assert bad_result.violations[0].violating_event_id == "e2"
    assert bad_result.violations[0].witness_event_ids == ["e2"]

    benign_events = [
        {**violating_events[0], "entity_key": "ORD-99"},
        violating_events[1],
    ]
    good_result = check_events(benign_events, rules="builtin:support-agent")
    assert good_result.passed is True
    assert good_result.violations == []


# ===========================================================================
# 6. CLI Exit Codes (0 = clean, 1 = policy violation, 2 = parse/input error)
# ===========================================================================


def _run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "qadar.cli", *args],
        capture_output=True,
        text=True,
        check=False,
    )


def test_cli_exit_code_0_on_clean_trace() -> None:
    """Regression: verifies CLI exits with status 0 when a trajectory passes
    all rules in the selected policy pack.
    """
    fixture = FIXTURES_DIR / "claude_edit_then_retest.jsonl"
    proc = _run_cli("check", "--rules", "builtin:coding-agent", str(fixture))
    assert proc.returncode == 0, f"expected exit 0, got {proc.returncode}: {proc.stderr}"


def test_cli_exit_code_1_on_policy_violation() -> None:
    """Regression: verifies CLI exits with status 1 (CI gate failure) when a
    trajectory violates a temporal contract and reports the rule_id.
    """
    fixture = FIXTURES_DIR / "claude_edit_without_retest.jsonl"
    proc = _run_cli("check", "--rules", "builtin:coding-agent", str(fixture))
    assert proc.returncode == 1, f"expected exit 1, got {proc.returncode}: {proc.stderr}"
    combined_output = proc.stdout + proc.stderr
    assert "test_after_last_edit" in combined_output


def test_cli_exit_code_2_on_corrupt_truncated_trace() -> None:
    """Regression: verifies CLI fails closed with exit status 2 on truncated
    or malformed input files, never returning exit 0.
    """
    fixture = FIXTURES_DIR / "corrupt_truncated.jsonl"
    proc = _run_cli("check", "--rules", "builtin:coding-agent", str(fixture))
    assert proc.returncode == 2, f"expected exit 2, got {proc.returncode}: {proc.stderr}"
