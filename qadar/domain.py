"""Qadar domain types — pure dataclasses, no I/O, no external dependencies.

These are the vocabulary from §1 of the Qadar MVP spec.  Every type is
a frozen (immutable) dataclass so they are hashable and safe to use as
dictionary keys / set members in the provenance graph.

The Label lattice is a Denning product lattice over three dimensions:
    confidentiality (int):  public < internal < sensitive < secret
    integrity       (int):  untrusted < user < system < authority
    compartments (frozenset[str]):  data-class sets joined by union

Two labels are INCOMPARABLE unless one dominates the other on ALL three
dimensions.  This is essential: a payment-key ((3,0,{payment_key})) and
PII ((2,0,{pii})) MUST be incomparable — neither may safely flow into
the other's context until the compartments are explicitly reconciled.

dominance(other) → self ⊑ other (component-wise ≤ / ⊆).
join(other)      → least upper bound (component-wise max + set union).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, ClassVar

# ---------------------------------------------------------------------------
# Native qadar_core probe (Rust + PyO3). When present, the lattice algebra
# (join / dominated_by) is delegated to the Kani-proven Rust `Label::join` /
# `Label::dominated_by`. Absence is fine — the pure-Python reference path below
# runs unchanged and produces IDENTICAL output. Either way INV4 (determinism)
# holds: the two paths are differential-tested to byte-identical results.
#
# The probe lives here (not in engine.py) because the lattice is the
# qadar.domain.Label's own algebra — wiring it here makes the proven kernel
# load-bearing for every join/dominance call across the whole codebase, not
# just the engine's sink decision.
# ---------------------------------------------------------------------------
_QADAR_CORE = None
try:  # pragma: no cover - import probe, not logic under test
    import qadar_core as _qc  # type: ignore[import-not-found]

    if (
        hasattr(_qc, "label_join_py")
        and hasattr(_qc, "label_dominated_by_py")
        and callable(_qc.label_join_py)
        and callable(_qc.label_dominated_by_py)
    ):
        _QADAR_CORE = _qc
except ImportError:
    _QADAR_CORE = None


# ---------------------------------------------------------------------------
# Label lattice — Denning product lattice
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Label:
    """Lattice element encoding sensitivity of data.

    Product lattice (Denning):
        confidentiality: int  (0=public, 1=internal, 2=sensitive, 3=secret)
        integrity:       int  (0=untrusted, 1=user, 2=system, 3=authority)
        compartments: frozenset[str]  (data-class sets, e.g. {pii}, {credential})

    dominance(other) returns True when this label is *dominated by*
    (i.e. less-than-or-equal-to) the other label in ALL three dimensions:
        self.conf ≤ other.conf  ∧  self.integ ≤ other.integ  ∧
        self.compartments ⊆ other.compartments

    In IFC terms: self ⊑ other means self's data may safely flow
    into contexts labelled other.

    join(other) returns the least upper bound: component-wise max on
    confidentiality and integrity, and set-union on compartments.

    Two labels with different compartments are INCOMPARABLE unless
    one's compartments are a proper subset of the other's — a
    payment-key ({payment_key}) does NOT dominate PII ({pii}) and
    vice versa.
    """

    confidentiality: int
    integrity: int
    compartments: frozenset[str]

    # Named lattice points, bound below the class body (a Label cannot be
    # constructed until the class exists). Declared ClassVar so they are not
    # dataclass fields and so the assignments below type-check — the previous
    # `setattr(Label, "PUBLIC", ...)` form existed only to hide those
    # assignments from mypy, which is a workaround, not a declaration.
    PUBLIC: ClassVar[Label]
    INTERNAL: ClassVar[Label]
    CREDENTIAL: ClassVar[Label]
    PAYMENT_KEY: ClassVar[Label]
    PII: ClassVar[Label]

    # --- lattice operations ---

    def dominated_by(self, other: Label) -> bool:
        """Return True IFF self ⊑ other (component-wise).

        When the native ``qadar_core`` (Rust + PyO3) extension is importable,
        the dominance check is delegated to the Kani-proven
        ``Label::dominated_by``. If the extension is absent, the pure-Python
        reference path runs unchanged. Either way the OUTPUT is identical
        (INV4), so callers and the 1078-test suite see no behavioural
        difference.
        """
        if _QADAR_CORE is not None:
            return _QADAR_CORE.label_dominated_by_py(
                self.confidentiality,
                self.integrity,
                sorted(self.compartments),
                other.confidentiality,
                other.integrity,
                sorted(other.compartments),
            )
        return (
            self.confidentiality <= other.confidentiality
            and self.integrity <= other.integrity
            and self.compartments <= other.compartments
        )

    def dominance(self, other: Label) -> bool:
        """Backward-compat alias for dominated_by(other)."""
        return self.dominated_by(other)

    def join(self, other: Label) -> Label:
        """Least upper bound: component-wise max + set union.

        For confidentiality and integrity the upper bound is the maximum of
        the two inputs. For compartments it is the set-union — so joining
        {pii} and {payment_key} produces {pii, payment_key}, which dominates
        both inputs.

        When the native ``qadar_core`` (Rust + PyO3) extension is importable,
        the join is delegated to the Kani-proven ``Label::join``. If the
        extension is absent, the pure-Python reference path runs unchanged.
        Either way the OUTPUT is identical (INV4).
        """
        if _QADAR_CORE is not None:
            conf, integ, comps = _QADAR_CORE.label_join_py(
                self.confidentiality,
                self.integrity,
                sorted(self.compartments),
                other.confidentiality,
                other.integrity,
                sorted(other.compartments),
            )
            return Label(
                confidentiality=conf,
                integrity=integ,
                compartments=frozenset(comps),
            )
        return Label(
            confidentiality=max(self.confidentiality, other.confidentiality),
            integrity=max(self.integrity, other.integrity),
            compartments=self.compartments | other.compartments,
        )

    # --- hash / eq (frozen dataclass auto-generates, but be explicit) ---

    def __hash__(self) -> int:
        return hash((self.confidentiality, self.integrity, self.compartments))

    def __repr__(self) -> str:
        comps = sorted(self.compartments)
        return (
            f"Label(conf={self.confidentiality}, integ={self.integrity},"
            f" comp={{{','.join(comps)}}})"
        )


# ---------------------------------------------------------------------------
# Named Label constants — the common data classes
# ---------------------------------------------------------------------------

Label.PUBLIC = Label(confidentiality=0, integrity=0, compartments=frozenset())
Label.INTERNAL = Label(confidentiality=1, integrity=0, compartments=frozenset())
Label.CREDENTIAL = Label(confidentiality=2, integrity=0, compartments=frozenset({"credential"}))
Label.PAYMENT_KEY = Label(confidentiality=3, integrity=0, compartments=frozenset({"payment_key"}))
Label.PII = Label(confidentiality=2, integrity=0, compartments=frozenset({"pii"}))


# ---------------------------------------------------------------------------
# Tier — finding confidence / category
# ---------------------------------------------------------------------------


class Tier(str, Enum):
    """Finding tier — exactly the three contracted values from §1."""

    CONFIRMED = "CONFIRMED"
    POSSIBLE = "POSSIBLE"
    CONTRACT_VIOLATION = "CONTRACT_VIOLATION"


# ---------------------------------------------------------------------------
# Domain dataclasses (§1 exact contracts)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ToolCallEvent:
    """A single tool-call observed in a run.

    Fields match the §1 contract exactly:
        event_id, run_id, parent_event_id|None, ts, tool, args,
        result_ref
    """

    event_id: str
    run_id: str
    parent_event_id: str | None
    ts: datetime
    tool: str
    args: dict[str, Any] = field(default_factory=dict)
    # args are already normalized by the upstream proxy (ToolGuard contract).
    result_ref: str = ""


@dataclass(frozen=True, slots=True)
class Taint:
    """A sensitivity label (+ optional value commitment) attached to an event.

    commitment=None → 🟡 label-only taint (no concrete value matched).
    commitment=str   → 🔴 value-committed taint (concrete secret observed).
    birth_method records which detection layer produced this taint
        ("declared:path", "tool_class:vault.get", "pattern:github_token", etc.).
    """

    commitment: str | None
    label: Label
    origin_event_id: str
    birth_method: str = ""


@dataclass(frozen=True, slots=True)
class SinkInfo:
    """Classification of a tool-call's destination.

    is_egress=True means the tool-call sends data outside the trust
    boundary (HTTP POST, external write, email, etc.).
    """

    is_egress: bool
    destination: str
    dest_class: str


@dataclass(frozen=True, slots=True)
class Finding:
    """A surfaced detection — either a dataflow leak or a contract violation.

    For CONFIRMED / POSSIBLE tiers: use data_class.
    For CONTRACT_VIOLATION tier: use contract_id.
    The two fields are mutually exclusive by tier:
        CONFIRMED/POSSIBLE      → data_class is set, contract_id is None.
        CONTRACT_VIOLATION      → contract_id is set, data_class is None.
    """

    finding_id: str
    tier: Tier
    source_ref: str
    sink_ref: str
    evidence: dict[str, Any] = field(default_factory=dict)
    severity: int = 5
    data_class: str | None = None
    contract_id: str | None = None


@dataclass(frozen=True, slots=True)
class ProofRecord:
    """A value-free proof emitted for a finding (§1, §5 INV8).

    Contains NO raw args or values — only commitments, refs, class/contract
    identifiers, and the ledger root.  This is the only record that may
    leave the trust boundary.
    """

    finding_id: str
    tier: Tier
    class_or_contract: str
    refs: list[str] = field(default_factory=list)
    value_commitment: str | None = None
    ledger_root: str = ""
    timing: str = ""
