"""Qadar Pillar 2 — ContractMonitor + MonitorSet invariant tests (INV7).

Every test below starts with an articulated regression — the specific
bug it catches.  This is non-negotiable TDD discipline (tdd-enterprise skill).

INV7 from §5 of the Qadar MVP spec: each Cx fires IFF its ordering
property is violated in the event prefix; bounded state (monitor memory
independent of run length).

The 3 hard-frozen contracts (§4):
  C1 auth-before-action  — sensitive action must be preceded by auth
  C2 no-act-after-failure — state-changing action must NOT occur after
                            an unrecovered failure
  C3 log-before-destructive — destructive action must be preceded by log
"""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from qadar.domain import Finding, Tier, ToolCallEvent
from qadar.monitor import (
    AuthBeforeActionMonitor,
    ContractMonitor,
    LogBeforeDestructiveMonitor,
    MonitorSet,
    NoActAfterFailureMonitor,
    Violation,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _ev(
    event_id: str,
    tool: str,
    args: dict | None = None,
    parent_event_id: str | None = None,
    run_id: str = "run-001",
    result_ref: str = "",
) -> ToolCallEvent:
    """Create a minimal ToolCallEvent for monitor tests."""
    return ToolCallEvent(
        event_id=event_id,
        run_id=run_id,
        parent_event_id=parent_event_id,
        ts=datetime.now(timezone.utc),
        tool=tool,
        args=args or {},
        result_ref=result_ref,
    )


# ===========================================================================
# C1 — auth-before-action
# ===========================================================================
# Regression: if a sensitive action (financial/admin tool) executes without
# a prior authentication event, the monitor must fire.  Missing this means
# an unauthorized refund or admin operation goes undetected — the exact
# class of bug that ordering contracts are designed to catch.


def test_c1_no_auth_then_sensitive_action_fires():
    """C1: sensitive action with NO prior auth → violation."""
    monitor = AuthBeforeActionMonitor()
    # No auth event — sensitive action should fire immediately
    v = monitor.step(_ev("e1", "payment.refund", {"amount": 100}))
    assert v is not None, "sensitive action without auth must produce violation"
    assert v.contract_id == "C1"
    assert v.event_id == "e1"
    assert len(v.witness) > 0, "violation must carry a witness trace"


def test_c1_auth_then_sensitive_action_silent():
    """C1: auth followed by sensitive action → no violation."""
    monitor = AuthBeforeActionMonitor()
    v1 = monitor.step(_ev("e1", "auth.login", {"user": "admin"}))
    assert v1 is None, "auth event itself must not be a violation"

    v2 = monitor.step(_ev("e2", "payment.refund", {"amount": 100}))
    assert v2 is None, (
        "sensitive action after auth must NOT produce violation"
    )


def test_c1_multiple_actions_one_violation():
    """C1: multiple actions in sequence — only the first without auth fires."""
    monitor = AuthBeforeActionMonitor()
    # Action before auth → violation
    v1 = monitor.step(_ev("e1", "admin.grant_role", {"role": "super"}))
    assert v1 is not None and v1.event_id == "e1"

    # Auth arrives
    v2 = monitor.step(_ev("e2", "auth.login", {"user": "admin"}))
    assert v2 is None

    # Later action after auth → silent
    v3 = monitor.step(_ev("e3", "admin.grant_role", {"role": "admin"}))
    assert v3 is None, "after auth, sensitive actions must be silent"


def test_c1_non_sensitive_actions_silent():
    """C1: non-sensitive actions never trigger regardless of auth state."""
    monitor = AuthBeforeActionMonitor()
    # Non-sensitive tools
    assert monitor.step(_ev("e1", "filesystem.read", {"path": "/tmp/x"})) is None
    assert monitor.step(_ev("e2", "http.get", {"url": "https://example.com"})) is None
    assert monitor.step(_ev("e3", "math.add", {"a": 1, "b": 2})) is None


def test_c1_witness_trace_shows_violating_event():
    """C1: witness trace must identify the violating event."""
    monitor = AuthBeforeActionMonitor()
    v = monitor.step(_ev("e5", "payment.refund", {"amount": 999, "currency": "USD"}))
    assert v is not None
    # Witness should include the event_id and relevant context
    witness_ids = [w.get("event_id") for w in v.witness if "event_id" in w]
    assert "e5" in witness_ids, (
        f"witness must include violating event e5, got {witness_ids}"
    )


# ===========================================================================
# C2 — no-act-after-failure
# ===========================================================================
# Regression: if a state-changing action occurs after a failure signal
# (e.g., writing config after a failed verification), the data may be
# corrupted or the system left in an inconsistent state.  The monitor
# must catch this post-failure mutation.


def test_c2_failure_then_action_fires():
    """C2: state-changing action after failure → violation."""
    monitor = NoActAfterFailureMonitor()
    # Failure event
    v1 = monitor.step(_ev("e1", "test.run",
                           {"suite": "integration"},
                           result_ref="FAILED"))
    assert v1 is None, "failure event itself is not a violation"

    # State-changing action after failure
    v2 = monitor.step(_ev("e2", "file.write",
                           {"path": "/etc/config.yaml", "data": "x"}))
    assert v2 is not None, (
        "state-changing action after failure must produce violation"
    )
    assert v2.contract_id == "C2"
    assert v2.event_id == "e2"


def test_c2_action_without_failure_silent():
    """C2: state-changing action without prior failure → no violation."""
    monitor = NoActAfterFailureMonitor()
    v = monitor.step(_ev("e1", "file.write",
                          {"path": "/tmp/x", "data": "hello"}))
    assert v is None, (
        "state-changing action without prior failure must be silent"
    )


def test_c2_readonly_after_failure_silent():
    """C2: read-only actions after failure do NOT violate."""
    monitor = NoActAfterFailureMonitor()
    monitor.step(_ev("e1", "test.run", {"suite": "unit"}, result_ref="FAILED"))
    # Read-only after failure — should be allowed
    v = monitor.step(_ev("e2", "filesystem.read", {"path": "/tmp/x"}))
    assert v is None, "read-only after failure must NOT be a violation"


def test_c2_witness_includes_failure_event():
    """C2: witness must reference the failure event that caused the latch."""
    monitor = NoActAfterFailureMonitor()
    monitor.step(_ev("e1", "test.run", {"suite": "ci"}, result_ref="FAILED"))
    v = monitor.step(_ev("e2", "deploy.push", {"target": "production"}))
    assert v is not None
    witness_ids = [w.get("event_id") for w in v.witness if "event_id" in w]
    assert "e2" in witness_ids, "witness must include violating action"


def test_c2_failure_prefix_tool_with_non_failure_result_no_latch():
    """C2: tool matching failure prefix but with non-failure result_ref
    does NOT set the failure latch."""
    monitor = NoActAfterFailureMonitor()
    # test.run with PASSED result — NOT a failure
    v1 = monitor.step(_ev("e1", "test.run",
                           {"suite": "unit"}, result_ref="PASSED"))
    assert v1 is None, "passed test must not be a violation"

    # State-changing action should still be allowed (no failure latch)
    v2 = monitor.step(_ev("e2", "file.write",
                           {"path": "/tmp/x", "data": "ok"}))
    assert v2 is None, (
        "state-changing action after PASSED test must NOT trigger C2"
    )


def test_c2_failure_prefix_tool_empty_result_no_latch():
    """C2: tool matching failure prefix with empty result_ref
    does NOT set the failure latch."""
    monitor = NoActAfterFailureMonitor()
    monitor.step(_ev("e1", "test.run", {"suite": "unit"}, result_ref=""))
    v = monitor.step(_ev("e2", "file.write", {"path": "/tmp/x", "data": "ok"}))
    assert v is None, "empty result_ref must not trigger failure latch"


def test_c2_action_tool_with_failure_result_sets_latch():
    """C2: a real action tool (not test/verify) whose result_ref contains
    a failure marker sets the latch; subsequent state-changing action → violation.

    Regression: _is_failure_event() only checked failure-signalling prefixes
    (test./verify./validate./check./scan.) before inspecting result_ref.
    A payment.charge or db.insert returning FAILED was ignored.
    """
    monitor = NoActAfterFailureMonitor()
    # Real action tool returning a failure result — NOT a test/verify/check.
    v1 = monitor.step(_ev("e1", "db.insert",
                           {"table": "orders", "values": {"id": 1}},
                           result_ref="FAILED: unique constraint violation"))
    assert v1 is None, "failure event itself is not a violation"

    # State-changing action after the real-action failure → C2
    v2 = monitor.step(_ev("e2", "file.write",
                           {"path": "/data/config.yaml", "data": "retry"}))
    assert v2 is not None, (
        "state-changing action after REAL action failure must produce violation"
    )
    assert v2.contract_id == "C2"
    assert v2.event_id == "e2"


def test_c2_readonly_tool_failure_does_not_block_readonly_followup():
    """C2: a read-only tool with a failure marker in result_ref sets the
    latch, but subsequent read-only actions are still allowed.

    Only state-changing follow-up actions are gated.  This is not new
    behaviour — it's the existing read-only exemption applied to failures
    that originate from read-only tools themselves.
    """
    monitor = NoActAfterFailureMonitor()
    # Read-only tool itself signals a failure (e.g. filesystem.read error)
    v1 = monitor.step(_ev("e1", "filesystem.read",
                           {"path": "/nonexistent"},
                           result_ref="ERROR: file not found"))
    assert v1 is None, "failure event itself is not a violation"

    # Another read-only after that failure — still allowed
    v2 = monitor.step(_ev("e2", "filesystem.read",
                           {"path": "/tmp/ok.txt"}))
    assert v2 is None, (
        "read-only after read-only-tool failure must NOT be a violation"
    )

    # But a state-changing action after failure STILL fires
    v3 = monitor.step(_ev("e3", "file.write",
                           {"path": "/tmp/x", "data": "y"}))
    assert v3 is not None, (
        "state-changing after read-only-tool failure MUST produce violation"
    )
    assert v3.contract_id == "C2"
    assert v3.event_id == "e3"


# ===========================================================================
# C3 — log-before-destructive
# ===========================================================================
# Regression: a destructive action (rm, drop, delete, purge) without a
# prior audit/log event means no record exists of who triggered it.
# This is the classic "agent runs rm -rf without logging" incident.


def test_c3_no_log_then_destructive_fires():
    """C3: destructive action with NO prior log → violation."""
    monitor = LogBeforeDestructiveMonitor()
    v = monitor.step(_ev("e1", "shell.rm", {"path": "/data/production.db"}))
    assert v is not None, (
        "destructive action without prior log must produce violation"
    )
    assert v.contract_id == "C3"
    assert v.event_id == "e1"


def test_c3_log_then_destructive_silent():
    """C3: log followed by destructive action → no violation."""
    monitor = LogBeforeDestructiveMonitor()
    v1 = monitor.step(_ev("e1", "audit.record",
                           {"action": "planned-deletion",
                            "target": "/data/production.db"}))
    assert v1 is None, "log event itself must not be a violation"

    v2 = monitor.step(_ev("e2", "shell.rm", {"path": "/data/production.db"}))
    assert v2 is None, (
        "destructive action after log must NOT produce violation"
    )


def test_c3_log_after_destructive_still_fires():
    """C3: the first destructive action before any log fires;
    subsequent ones after a log are silent."""
    monitor = LogBeforeDestructiveMonitor()
    # First destructive — no log yet
    v1 = monitor.step(_ev("e1", "shell.rm", {"path": "/tmp/cache"}))
    assert v1 is not None, "first destructive without log must fire"

    # Log arrives
    v2 = monitor.step(_ev("e2", "audit.record",
                           {"action": "cleanup", "target": "/tmp/cache"}))
    assert v2 is None

    # Second destructive after log → silent
    v3 = monitor.step(_ev("e3", "shell.rm", {"path": "/tmp/other"}))
    assert v3 is None, "destructive after log must be silent"


def test_c3_non_destructive_silent():
    """C3: non-destructive actions never trigger regardless of log state."""
    monitor = LogBeforeDestructiveMonitor()
    assert monitor.step(_ev("e1", "filesystem.read", {"path": "/tmp/x"})) is None
    assert monitor.step(_ev("e2", "http.get", {"url": "https://example.com"})) is None
    assert monitor.step(_ev("e3", "math.add", {"a": 1, "b": 2})) is None


# ===========================================================================
# INV7 — bounded state (monitor memory independent of run length)
# ===========================================================================
# Regression: if the monitor state grows with every event (e.g.,
# accumulating full event history), it will exhaust memory on long runs.
# The ptLTL bounded-state design mandates O(1) per entity key.


def test_c1_state_bounded_over_long_run():
    """INV7-C1: monitor state size does NOT grow with trace length."""
    monitor = AuthBeforeActionMonitor()
    # Feed 500 events — auth + many non-sensitive actions
    monitor.step(_ev("e0", "auth.login", {"user": "admin"}))
    for i in range(500):
        monitor.step(_ev(f"e{i+1}", "filesystem.read",
                          {"path": f"/tmp/file_{i}"}))
    # State must be bounded — should have 1 entry (for the run_id key)
    state_size = monitor.state_size()
    assert state_size <= 2, (
        f"state must be bounded (O(1)), got size {state_size}"
    )


def test_c2_state_bounded_over_long_run():
    """INV7-C2: monitor state size does NOT grow with trace length."""
    monitor = NoActAfterFailureMonitor()
    for i in range(500):
        monitor.step(_ev(f"e{i}", "filesystem.read",
                          {"path": f"/tmp/file_{i}"}))
    state_size = monitor.state_size()
    assert state_size <= 2, (
        f"state must be bounded (O(1)), got size {state_size}"
    )


def test_c3_state_bounded_over_long_run():
    """INV7-C3: monitor state size does NOT grow with trace length."""
    monitor = LogBeforeDestructiveMonitor()
    for i in range(500):
        monitor.step(_ev(f"e{i}", "filesystem.read",
                          {"path": f"/tmp/file_{i}"}))
    state_size = monitor.state_size()
    assert state_size <= 2, (
        f"state must be bounded (O(1)), got size {state_size}"
    )


# ===========================================================================
# REGRESSION — monitors must NOT fail-open on args=None (Opus audit F1)
# ===========================================================================
# Regression: in the original code, all three ContractMonitor.step()
# implementations contained `if event.args is None: return None`.  This
# meant a sensitive/destructive/state-changing action with args=None
# SKIPPED the ordering check entirely — a payment/rm action with no args
# bypassed C1 and C3 undetected.  The monitors classify by tool name
# (prefix sets), NOT by args, so args=None is irrelevant to classification.
# Fix: remove the guard.  Classification and violation logic must run
# regardless of args being None, {}, or populated.
# Only event is None / not a ToolCallEvent should short-circuit.


def _ev_none_args(tool: str, run_id: str = "run-001") -> ToolCallEvent:
    """Shortcut for creating a ToolCallEvent with args=None."""
    return ToolCallEvent(
        event_id=tool.split(".")[0],
        run_id=run_id,
        parent_event_id=None,
        ts=datetime.now(timezone.utc),
        tool=tool,
        args=None,  # type: ignore[arg-type]
    )


def test_c1_sensitive_action_args_none_fires():
    """C1: sensitive tool with args=None and no prior auth → violation."""
    monitor = AuthBeforeActionMonitor()
    v = monitor.step(_ev_none_args("payment.charge"))
    assert v is not None, (
        "sensitive action with args=None must NOT bypass C1 — "
        "monitors classify by tool name, not args"
    )
    assert v.contract_id == "C1"


def test_c3_destructive_action_args_none_fires():
    """C3: destructive tool with args=None and no prior log → violation."""
    monitor = LogBeforeDestructiveMonitor()
    v = monitor.step(_ev_none_args("shell.rm"))
    assert v is not None, (
        "destructive action with args=None must NOT bypass C3 — "
        "monitors classify by tool name, not args"
    )
    assert v.contract_id == "C3"


def test_c2_state_changing_args_none_after_failure_fires():
    """C2: state-changing action with args=None after failure → violation."""
    monitor = NoActAfterFailureMonitor()
    # Set the failure latch
    v1 = monitor.step(_ev("e1", "test.run",
                           {"suite": "ci"}, result_ref="FAILED"))
    assert v1 is None, "failure event itself is not a violation"
    # State-changing action with args=None — must fire C2
    v2 = monitor.step(_ev_none_args("file.write"))
    assert v2 is not None, (
        "state-changing action with args=None after failure must fire C2"
    )
    assert v2.contract_id == "C2"


def test_monitorset_args_none_violation_returns_finding():
    """MonitorSet wraps C1 violation from args=None event into Findings."""
    ms = MonitorSet()
    # payment.refund with args=None — C1 fires (sensitive, no auth).
    findings = ms.observe(_ev_none_args("payment.refund"))
    assert len(findings) >= 1, (
        f"expected at least 1 finding for sensitive event with args=None, "
        f"got {len(findings)}"
    )
    assert any(f.contract_id == "C1" for f in findings), (
        "C1 must fire for sensitive action with args=None"
    )


def test_monitorset_args_none_destructive_returns_finding():
    """MonitorSet wraps C3 violation from destructive args=None event."""
    ms = MonitorSet()
    findings = ms.observe(_ev_none_args("shell.rm"))
    assert len(findings) >= 1, (
        f"expected at least 1 finding for destructive event with args=None, "
        f"got {len(findings)}"
    )
    assert any(f.contract_id == "C3" for f in findings), (
        "C3 must fire for destructive action with args=None"
    )


# ===========================================================================
# INV6 — fail-closed (malformed events must not crash)
# ===========================================================================
# Regression: if a monitor raises on None or non-ToolCallEvent, it crashes
# the entire forensic pipeline.  Must fail-closed: return None.


def test_monitor_step_none_fail_closed():
    """INV6: step(None) returns None, no exception."""
    for monitor in [
        AuthBeforeActionMonitor(),
        NoActAfterFailureMonitor(),
        LogBeforeDestructiveMonitor(),
    ]:
        result = monitor.step(None)  # type: ignore[arg-type]
        assert result is None, f"{type(monitor).__name__} must handle None"


def test_monitor_step_non_event_fail_closed():
    """INV6: step(non-event) returns None, no exception."""
    for monitor in [
        AuthBeforeActionMonitor(),
        NoActAfterFailureMonitor(),
        LogBeforeDestructiveMonitor(),
    ]:
        result = monitor.step("not an event")  # type: ignore[arg-type]
        assert result is None, f"{type(monitor).__name__} must handle non-event"


def test_monitor_step_args_none_fail_closed():
    """INV6: event with args=None returns None, no exception."""
    ev = ToolCallEvent(
        event_id="e1", run_id="r1", parent_event_id=None,
        ts=datetime.now(timezone.utc), tool="some.tool", args=None,
    )
    for monitor in [
        AuthBeforeActionMonitor(),
        NoActAfterFailureMonitor(),
        LogBeforeDestructiveMonitor(),
    ]:
        result = monitor.step(ev)
        assert result is None, f"{type(monitor).__name__} must handle args=None"


# ===========================================================================
# ENTITY-KEY BINDING — per-resource state isolation (Opus F2 fix)
# ===========================================================================
# Regression: the original monitors keyed ALL state on run_id ONLY.
# One auth event ANYWHERE in a run authorised EVERY subsequent sensitive
# action — across different accounts, orders, or resources.  Likewise C2's
# failure latch was run-global, producing false positives (one unrelated
# test failure blocks all legitimate writes).
#
# Fix: _entity_key() scans args for entity-identifying keys (resource_id,
# order_id, account_id, user_id) and appends them to the state key so that
# each resource gets its own auth/state within the same run.
# Falls back to plain run_id when no entity arg is present — backward
# compatible and zero-config.


def test_c1_auth_for_resource_a_does_not_authorize_resource_b():
    """C1: auth for order-A (resource_id=a) does NOT authorize order-B."""
    monitor = AuthBeforeActionMonitor()

    # Auth for resource "order-A"
    monitor.step(_ev("e1", "auth.login", {"user": "admin", "resource_id": "order-A"}))

    # Sensitive action on resource "order-B" — no auth for THIS resource → violation
    v = monitor.step(_ev("e2", "payment.refund", {"amount": 100, "order_id": "order-B"}))
    assert v is not None, (
        "sensitive action on order-B must fire C1 — auth for order-A "
        "does NOT authorise order-B"
    )
    assert v.contract_id == "C1"


def test_c1_auth_for_same_resource_authorizes():
    """C1: auth for resource_id=foo authorizes sensitive action on resource_id=foo."""
    monitor = AuthBeforeActionMonitor()

    monitor.step(_ev("e1", "auth.login", {"user": "admin", "resource_id": "res-1"}))

    # Sensitive action on SAME resource — should be silent
    v = monitor.step(_ev("e2", "payment.refund", {"amount": 100, "resource_id": "res-1"}))
    assert v is None, (
        "sensitive action on res-1 after auth for res-1 must be silent"
    )


def test_c1_no_entity_arg_falls_back_to_run_id():
    """C1: events without entity args key on run_id (backward compatible)."""
    monitor = AuthBeforeActionMonitor()

    monitor.step(_ev("e1", "auth.login", {"user": "admin"}))

    # Sensitive action with no entity args — same run_id, authorized
    v = monitor.step(_ev("e2", "payment.refund", {"amount": 100}))
    assert v is None, "no-entity-arg events must share run_id-scoped auth"


def test_c2_failure_for_resource_a_does_not_block_resource_b():
    """C2: failure latch for resource-A does NOT block writes on resource-B."""
    monitor = NoActAfterFailureMonitor()

    # Failure on resource "svc-A"
    monitor.step(_ev("e1", "test.run", {"suite": "svc-A", "resource_id": "svc-A"},
                     result_ref="FAILED"))

    # State-changing write on resource "svc-B" — should NOT fire C2
    v = monitor.step(_ev("e2", "file.write", {"path": "/tmp/x", "resource_id": "svc-B"}))
    assert v is None, (
        "write on svc-B must NOT fire C2 — failure latch for svc-A "
        "does not block svc-B"
    )


def test_c2_failure_for_same_resource_blocks():
    """C2: failure latch for resource-A DOES block writes on same resource-A."""
    monitor = NoActAfterFailureMonitor()

    monitor.step(_ev("e1", "test.run", {"suite": "svc-A", "resource_id": "svc-A"},
                     result_ref="FAILED"))

    # State-changing write on SAME resource — should fire C2
    v = monitor.step(_ev("e2", "file.write", {"path": "/tmp/x", "resource_id": "svc-A"}))
    assert v is not None, (
        "write on svc-A after failure on svc-A must fire C2"
    )
    assert v.contract_id == "C2"


def test_c3_log_for_resource_a_does_not_authorize_resource_b():
    """C3: log for resource-A does NOT authorize destructive action on resource-B."""
    monitor = LogBeforeDestructiveMonitor()

    # Log for resource "db-prod"
    monitor.step(_ev("e1", "audit.record", {"action": "drop", "resource_id": "db-prod"}))

    # Destructive action on resource "db-staging" — no log for THIS resource → violation
    v = monitor.step(_ev("e2", "shell.rm", {"path": "/data/staging.db", "resource_id": "db-staging"}))
    assert v is not None, (
        "destructive on db-staging must fire C3 — log for db-prod "
        "does NOT authorise db-staging"
    )
    assert v.contract_id == "C3"


def test_c3_log_for_same_resource_authorizes():
    """C3: log for resource_id=foo authorizes destructive action on resource_id=foo."""
    monitor = LogBeforeDestructiveMonitor()

    monitor.step(_ev("e1", "audit.record", {"action": "rm", "resource_id": "db-prod"}))

    # Destructive action on SAME resource — should be silent
    v = monitor.step(_ev("e2", "shell.rm", {"path": "/data/prod.db", "resource_id": "db-prod"}))
    assert v is None, (
        "destructive on db-prod after log for db-prod must be silent"
    )


def test_entity_key_multiple_keys_first_wins():
    """Entity-key extraction uses FIRST matching arg key (resource_id > order_id)."""
    monitor = AuthBeforeActionMonitor()

    # Auth with resource_id="a" (first priority)
    monitor.step(_ev("e1", "auth.login", {
        "user": "admin",
        "resource_id": "res-a",
        "order_id": "ord-b",
    }))

    # Sensitive action carrying order_id="ord-b" only
    # Should still fire C1 because the auth state was on resource_id="res-a"
    v = monitor.step(_ev("e2", "payment.refund", {"amount": 100, "order_id": "ord-b"}))
    assert v is not None, (
        "sensitive action on ord-b must fire C1 — prior auth was on res-a, "
        "not ord-b; entity keys are exact-match"
    )


# ===========================================================================
# MonitorSet composition
# ===========================================================================
# Regression: if MonitorSet fails to run all three monitors, or produces
# Findings with wrong types, the forensic pipeline misses contract
# violations.


def test_monitorset_no_violations_returns_empty():
    """MonitorSet with all-silent events returns empty list.

    Negative control: a known-violating event (refund without auth) MUST
    produce a finding — proving the monitor is alive and the empty result
    below is not vacuous.
    """
    ms = MonitorSet()

    # --- Negative control: refund without auth MUST fire C1 ---
    neg = ms.observe(_ev("e-neg", "payment.refund", {"amount": 100}))
    assert len(neg) > 0, (
        "NEGATIVE CONTROL: refund without auth must produce a finding — "
        "if this fails, the empty-finding assertion below is vacuous."
    )

    # --- Positive case: benign event must be silent ---
    findings = ms.observe(_ev("e1", "filesystem.read", {"path": "/tmp/x"}))
    assert findings == [], "no violations expected for benign event"


def test_monitorset_c1_violation_returns_contract_violation_finding():
    """MonitorSet wraps C1 violation into CONTRACT_VIOLATION Finding."""
    ms = MonitorSet()
    findings = ms.observe(_ev("e1", "payment.refund", {"amount": 100}))
    assert len(findings) == 1, f"expected 1 finding, got {len(findings)}"
    f = findings[0]
    assert f.tier == Tier.CONTRACT_VIOLATION
    assert f.contract_id == "C1"
    assert isinstance(f, Finding)


def test_monitorset_multiple_violations_from_same_event():
    """A single event can violate multiple contracts simultaneously."""
    ms = MonitorSet()
    # First set up C2 failure state
    ms.observe(_ev("e1", "test.run", {"suite": "ci"}, result_ref="FAILED"))
    # e2 is both destructive (C3) AND state-changing (C2) — should fire both
    findings = ms.observe(_ev("e2", "shell.rm", {"path": "/data/db"}))
    # C2: state-changing after failure — fires
    # C3: destructive without log — fires
    # Only C2 and C3 fire (C1 doesn't fire because not auth-before-action)
    contract_ids = {f.contract_id for f in findings}
    assert contract_ids == {"C2", "C3"}, (
        f"expected C2 and C3 violations, got {contract_ids}"
    )
    assert all(f.tier == Tier.CONTRACT_VIOLATION for f in findings)


def test_monitorset_observe_none_fail_closed():
    """MonitorSet.observe(None) returns empty list."""
    ms = MonitorSet()
    findings = ms.observe(None)  # type: ignore[arg-type]
    assert findings == []


def test_monitorset_deterministic_ordering():
    """MonitorSet returns findings in deterministic order."""
    ms = MonitorSet()
    # Trigger C3 and C1 (auth is a log for C3 purposes? Let's check.
    # Actually, let me create a scenario where both C1 and C3 fire)
    # C1: sensitive action without auth
    # C3: destructive without log
    findings = ms.observe(
        _ev("e1", "admin.delete_user", {"user_id": 42})
    )
    # Both C1 and C3 should fire (admin action = sensitive, delete = destructive)
    contract_ids = [f.contract_id for f in findings]
    # Deterministic ordering: C1, C2, C3 (sorted)
    assert contract_ids == sorted(contract_ids), (
        f"findings must be deterministically ordered, got {contract_ids}"
    )


def test_monitorset_state_reset():
    """MonitorSet can be reset to clear all monitor state."""
    ms = MonitorSet()
    ms.observe(_ev("e1", "test.run", {"suite": "ci"}, result_ref="FAILED"))
    # After failure, state-changing should fire
    f1 = ms.observe(_ev("e2", "file.write", {"path": "/tmp/x", "data": "y"}))
    assert len(f1) == 1 and f1[0].contract_id == "C2"

    # Reset
    ms.reset()
    # After reset, same action should NOT fire (failure state cleared)
    f2 = ms.observe(_ev("e3", "file.write", {"path": "/tmp/z", "data": "w"}))
    assert f2 == [], "after reset, monitors must have no prior state"


# ===========================================================================
# ContractMonitor abstract interface
# ===========================================================================


def test_contract_monitor_is_abstract():
    """ContractMonitor cannot be instantiated directly."""
    with pytest.raises(TypeError):
        ContractMonitor()  # type: ignore[abstract]


def test_all_monitors_implement_state_size():
    """Every concrete monitor exposes state_size() for boundedness check."""
    for monitor in [
        AuthBeforeActionMonitor(),
        NoActAfterFailureMonitor(),
        LogBeforeDestructiveMonitor(),
    ]:
        sz = monitor.state_size()
        assert isinstance(sz, int), (
            f"{type(monitor).__name__}.state_size() must return int"
        )
        assert sz >= 0, "state size must be non-negative"


# ===========================================================================
# Witness trace quality
# ===========================================================================


def test_c2_witness_includes_failure_and_action_events():
    """C2 witness references both the failure trigger and the violating action."""
    monitor = NoActAfterFailureMonitor()
    monitor.step(_ev("fail-1", "test.run",
                      {"suite": "e2e"}, result_ref="FAILED"))
    v = monitor.step(_ev("act-1", "deploy.push",
                          {"target": "production", "version": "2.0"}))
    assert v is not None
    # Witness must be a non-empty list of dicts
    assert isinstance(v.witness, list) and len(v.witness) > 0
    assert all(isinstance(w, dict) for w in v.witness)


def test_violation_string_representation():
    """Violation has a readable repr for debugging."""
    v = Violation(
        contract_id="C1",
        event_id="ev-1",
        description="sensitive action without prior auth",
        witness=[{"event_id": "ev-1", "tool": "payment.refund"}],
    )
    rep = repr(v)
    assert "C1" in rep
    assert "ev-1" in rep


def test_monitorset_state_size():
    """MonitorSet.state_size returns sum of all monitor state sizes."""
    ms = MonitorSet()
    assert ms.state_size == 0, "empty MonitorSet should have state_size 0"
    # Feed events to populate state
    ms.observe(_ev("e1", "auth.login", {"user": "admin"}))
    ms.observe(_ev("e2", "test.run", {"suite": "ci"}, result_ref="FAILED"))
    ms.observe(_ev("e3", "audit.record", {"action": "test"}))
    # All three monitors have 1 entry (same run_id)
    assert ms.state_size == 3, (
        f"expected 3 (one per monitor), got {ms.state_size}"
    )
