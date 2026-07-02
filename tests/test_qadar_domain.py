"""Property tests + unit tests for Qadar domain types and Label lattice.

§5 invariants encoded as hypothesis property tests.
Articulated regressions precede every test.

The Label is now a Denning product lattice over three dimensions:
  confidentiality × integrity × compartments.
Two labels are INCOMPARABLE unless one dominates on ALL dimensions.
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum

from hypothesis import given
from hypothesis import strategies as st

# ---------------------------------------------------------------------------
# Regression articulation per test
# ---------------------------------------------------------------------------
# test_label_reflexive: catches non-reflexive dominance (e.g. a bug where
#   a.dominance(a) returns False).
# test_label_antisymmetric: catches broken comparison where two labels with
#   different configurations both claim to dominate each other.
# test_label_transitive: catches ordering bugs from wrong component comparisons.
# test_label_join_upper_bound: catches join returning a non-upper-bound
#   (e.g. a label lower than one of the inputs).
# test_label_join_least_upper_bound: catches join returning a non-minimal
#   upper bound (e.g. always returning the top element).
# test_label_join_consistent_with_dominance: catches dominance/join mismatch.
# test_label_payment_key_vs_pii_incomparable: catches a total-order mindset —
#   if payment_key and pii are comparable, the lattice is still flat and
#   cannot express data-class distinctions needed by the DeclassPolicy.
# test_label_pii_constant_exists: catches missing PII constant.
# test_tool_call_event_fields_roundtrip: catches missing or mistyped fields
#   on the core event type.
# test_taint_commitment_none_allowed: catches Taint rejecting commitment=None
#   (needed for 🟡 label-only taint).
# test_finding_tiers_correct: catches wrong tier enum values.
# test_proof_record_value_free: catches raw arg/value leakage (INV8).


# ---------------------------------------------------------------------------
# Label lattice property tests (hypothesis)
# ---------------------------------------------------------------------------

# Map of named-label keys to their (conf, integ, compartments) tuples
_NAMED: dict[str, tuple[int, int, frozenset[str]]] = {
    "PUBLIC":       (0, 0, frozenset()),
    "INTERNAL":     (1, 0, frozenset()),
    "CREDENTIAL":   (2, 0, frozenset({"credential"})),
    "PAYMENT_KEY":  (3, 0, frozenset({"payment_key"})),
    "PII":          (2, 0, frozenset({"pii"})),
}

# Strategy: pick any label from the known named set
_label_strategy = st.sampled_from(sorted(_NAMED))


def _label_from_str(s: str):
    """Helper: construct a Label from a named key."""
    from qadar.domain import Label

    conf, integ, comp = _NAMED[s]
    return Label(confidentiality=conf, integrity=integ, compartments=comp)


@given(a=_label_strategy)
def test_label_reflexive(a: str):
    """INV1-lattice: dominance is reflexive. ∀a: a ⪯ a."""
    label = _label_from_str(a)
    assert label.dominance(label) is True


@given(a=_label_strategy, b=_label_strategy)
def test_label_antisymmetric(a: str, b: str):
    """INV1-lattice: dominance is antisymmetric.
    If a ⪯ b and b ⪯ a, then a == b."""
    la, lb = _label_from_str(a), _label_from_str(b)
    if la.dominance(lb) and lb.dominance(la):
        assert la == lb


@given(a=_label_strategy, b=_label_strategy, c=_label_strategy)
def test_label_transitive(a: str, b: str, c: str):
    """INV1-lattice: dominance is transitive.
    If a ⪯ b and b ⪯ c, then a ⪯ c."""
    la, lb, lc = _label_from_str(a), _label_from_str(b), _label_from_str(c)
    if la.dominance(lb) and lb.dominance(lc):
        assert la.dominance(lc)


@given(a=_label_strategy, b=_label_strategy)
def test_label_join_upper_bound(a: str, b: str):
    """INV1-lattice: join is an upper bound.
    ∀a,b: a ⪯ a.join(b) ∧ b ⪯ a.join(b)."""
    la, lb = _label_from_str(a), _label_from_str(b)
    j = la.join(lb)
    assert la.dominance(j), f"{la}.join({lb}) = {j}; expected {la} ⪯ {j}"
    assert lb.dominance(j), f"{la}.join({lb}) = {j}; expected {lb} ⪯ {j}"


@given(a=_label_strategy, b=_label_strategy, c=_label_strategy)
def test_label_join_least_upper_bound(a: str, b: str, c: str):
    """INV1-lattice: join is the LEAST upper bound.
    If a ⪯ c and b ⪯ c, then a.join(b) ⪯ c."""
    la, lb, lc = _label_from_str(a), _label_from_str(b), _label_from_str(c)
    if la.dominance(lc) and lb.dominance(lc):
        j = la.join(lb)
        assert j.dominance(lc), (
            f"{la}.join({lb}) = {j} but {j} does not dominate {lc}"
        )


@given(a=_label_strategy, b=_label_strategy)
def test_label_join_consistent_with_dominance(a: str, b: str):
    """INV1-lattice: a ⪯ b ⇔ a.join(b) == b."""
    la, lb = _label_from_str(a), _label_from_str(b)
    assert la.dominance(lb) == (la.join(lb) == lb)


# ---------------------------------------------------------------------------
# Incomparability — the new capability the product lattice enables
# ---------------------------------------------------------------------------


def test_label_payment_key_vs_pii_incomparable():
    """Regression: payment_key and pii MUST be incomparable.

    PAYMENT_KEY = (conf=3, integ=0, comp={payment_key})
    PII         = (conf=2, integ=0, comp={pii})

    Neither dominates the other: payment_key has higher confidentiality
    but PII has a different compartment, so payment_key's compartments
    do NOT include {pii} and PII's compartments do NOT include {payment_key}.

    This is WHY the flat IntEnum chain was replaced — it could not express
    that these are different DATA CLASSES that require explicit declassification
    to cross between.
    """
    from qadar.domain import Label

    pk = Label.PAYMENT_KEY
    pi = Label.PII

    assert not pk.dominance(pi), (
        f"PAYMENT_KEY ({pk}) must NOT dominate PII ({pi}) — different compartments"
    )
    assert not pi.dominance(pk), (
        f"PII ({pi}) must NOT dominate PAYMENT_KEY ({pk}) — different compartments"
    )

    # Their join must dominate both (it merges the compartments)
    joined = pk.join(pi)
    assert pk.dominance(joined), "join must dominate payment_key"
    assert pi.dominance(joined), "join must dominate pii"
    assert sorted(joined.compartments) == ["payment_key", "pii"], (
        f"join compartments should merge both: {joined.compartments}"
    )


def test_label_pii_constant_exists():
    """PII label constant must be defined and have correct structure."""
    from qadar.domain import Label

    assert hasattr(Label, "PII"), "Label.PII must exist"
    assert Label.PII.confidentiality == 2
    assert Label.PII.compartments == frozenset({"pii"})


def test_label_dominated_by_semantics():
    """Regression: dominated_by must match dominance (backward compat)."""
    from qadar.domain import Label

    pk = Label.PAYMENT_KEY
    pub = Label.PUBLIC

    # PUBLIC is dominated by everything
    assert pub.dominated_by(pk) is True
    assert pub.dominance(pk) is True
    # The two methods are identical
    assert pub.dominated_by(Label.INTERNAL) == pub.dominance(Label.INTERNAL)


# ---------------------------------------------------------------------------
# Domain type unit tests
# ---------------------------------------------------------------------------


def test_tool_call_event_fields_roundtrip():
    """ToolCallEvent must hold exactly the contracted fields."""
    from qadar.domain import ToolCallEvent

    ts = datetime.now(timezone.utc)
    ev = ToolCallEvent(
        event_id="ev-001",
        run_id="run-001",
        parent_event_id=None,
        ts=ts,
        tool="filesystem.read",
        args={"path": "/tmp/data.txt"},
        result_ref="ref-001",
    )

    assert ev.event_id == "ev-001"
    assert ev.run_id == "run-001"
    assert ev.parent_event_id is None
    assert ev.ts == ts
    assert ev.tool == "filesystem.read"
    assert ev.args == {"path": "/tmp/data.txt"}
    assert ev.result_ref == "ref-001"

    # parent_event_id can be set
    ev2 = ToolCallEvent(
        event_id="ev-002",
        run_id="run-001",
        parent_event_id="ev-001",
        ts=ts,
        tool="filesystem.write",
        args={"path": "/tmp/out.txt"},
        result_ref="ref-002",
    )
    assert ev2.parent_event_id == "ev-001"


def test_taint_commitment_none_allowed():
    """Taint with commitment=None is valid (🟡 label-only taint)."""
    from qadar.domain import Label, Taint

    t = Taint(commitment=None, label=Label.CREDENTIAL, origin_event_id="ev-001")
    assert t.commitment is None
    assert t.label == Label.CREDENTIAL
    assert t.origin_event_id == "ev-001"


def test_taint_with_commitment():
    """Taint with a commitment string is valid (🔴 value-committed taint)."""
    from qadar.domain import Label, Taint

    t = Taint(
        commitment="sha256:abc123", label=Label.PAYMENT_KEY, origin_event_id="ev-003"
    )
    assert t.commitment == "sha256:abc123"
    assert t.label == Label.PAYMENT_KEY


def test_sink_info_egress_detection():
    """SinkInfo correctly models whether a destination is an egress point."""
    from qadar.domain import SinkInfo

    egress_sink = SinkInfo(
        is_egress=True, destination="https://evil.com/webhook", dest_class="external-http"
    )
    assert egress_sink.is_egress is True
    assert egress_sink.destination == "https://evil.com/webhook"

    internal_sink = SinkInfo(
        is_egress=False, destination="local-logs", dest_class="audit"
    )
    assert internal_sink.is_egress is False


def test_finding_tiers_correct():
    """Finding.tier must be one of CONFIRMED, POSSIBLE, CONTRACT_VIOLATION."""
    from qadar.domain import Tier

    # Tier must be an enum
    assert issubclass(Tier, Enum)

    # Exactly expected members
    members = {m.name for m in Tier}
    assert members == {"CONFIRMED", "POSSIBLE", "CONTRACT_VIOLATION"}

    # Tier values are stable strings
    assert Tier.CONFIRMED.value == "CONFIRMED"
    assert Tier.POSSIBLE.value == "POSSIBLE"
    assert Tier.CONTRACT_VIOLATION.value == "CONTRACT_VIOLATION"


def test_finding_construction():
    """Finding dataclass holds the contracted fields."""
    from qadar.domain import Finding, Tier

    f = Finding(
        finding_id="f-001",
        tier=Tier.CONFIRMED,
        data_class="PAYMENT_KEY",
        source_ref="ev-003",
        sink_ref="ev-007",
        evidence={"taint_origin": "ev-003", "egress_arg": "body.api_key"},
        severity=8,
    )
    assert f.finding_id == "f-001"
    assert f.tier == Tier.CONFIRMED
    assert f.data_class == "PAYMENT_KEY"
    assert f.source_ref == "ev-003"
    assert f.sink_ref == "ev-007"
    assert f.severity == 8

    # Contract violation uses contract_id field
    f2 = Finding(
        finding_id="f-002",
        tier=Tier.CONTRACT_VIOLATION,
        contract_id="C1-auth-before-action",
        source_ref="ev-005",
        sink_ref="ev-005",
        evidence={"witness": ["ev-001", "ev-005"]},
        severity=6,
    )
    assert f2.tier == Tier.CONTRACT_VIOLATION
    assert f2.contract_id == "C1-auth-before-action"


def test_proof_record_value_free():
    """ProofRecord must contain NO raw arg/values — only commitments, refs, class, ledger_root (INV8)."""
    from qadar.domain import ProofRecord, Tier

    pr = ProofRecord(
        finding_id="f-001",
        tier=Tier.CONFIRMED,
        class_or_contract="PAYMENT_KEY",
        refs=["ev-003", "ev-007"],
        value_commitment="sha256:abc123",
        ledger_root="root-abc",
        timing="2024-01-01T00:00:00Z",
    )
    # Must not expose raw values — only commitments
    assert pr.value_commitment == "sha256:abc123"
    assert isinstance(pr.refs, list)
    assert all(isinstance(r, str) for r in pr.refs)
    # No raw args field
    assert not hasattr(pr, "raw_args")
    assert not hasattr(pr, "args")


def test_proof_record_no_commitment_allowed():
    """ProofRecord with value_commitment=None is valid (🟡 findings)."""
    from qadar.domain import ProofRecord, Tier

    pr = ProofRecord(
        finding_id="f-002",
        tier=Tier.POSSIBLE,
        class_or_contract="CREDENTIAL",
        refs=["ev-004", "ev-006"],
        value_commitment=None,
        ledger_root="root-def",
        timing="2024-01-01T00:01:00Z",
    )
    assert pr.value_commitment is None
    assert pr.tier == Tier.POSSIBLE
