"""Qadar domain types — pure dataclasses, no I/O, no external dependencies.

These are the vocabulary from §1 of the Qadar MVP spec.  Every type is
a frozen (immutable) dataclass so they are hashable and safe to use as
dictionary keys / set members in the provenance graph.

The Label lattice is a total order (chain) over sensitivity classes:
    PUBLIC < INTERNAL < CREDENTIAL < PAYMENT_KEY

dominance(other)  →  self is less-than-or-equal-to other in the order.
join(other)       →  least upper bound (max sensitivity).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum, IntEnum
from typing import Any

# ---------------------------------------------------------------------------
# Label lattice — total order over sensitivity data classes
# ---------------------------------------------------------------------------
#
# The integer values encode the chain order explicitly:
#   PUBLIC(0) < INTERNAL(1) < CREDENTIAL(2) < PAYMENT_KEY(3)
#
# dominance(self, other) returns True IFF self.level <= other.level.
# join(self, other) returns the label with max(self.level, other.level).
#
# Design justification (Ousterhout deep module):
#   The caller only sees dominance(other) → bool and join(other) → Label.
#   The integer ordering is a hidden implementation detail — the lattice
#   laws are guaranteed regardless of how levels are encoded internally.


class Label(IntEnum):
    """Lattice element encoding sensitivity of data.

    Total order (chain):
        PUBLIC < INTERNAL < CREDENTIAL < PAYMENT_KEY

    dominance(other) returns True when this label is *dominated by*
    (i.e. less-than-or-equal-to) the other label in the sensitivity
    order.  In IFC terms: self ⊑ other means self's data may safely
    flow into contexts labelled other.

    join(other) returns the least upper bound — the label that dominates
    both inputs and is dominated by every other common upper bound.
    """

    PUBLIC = 0
    INTERNAL = 1
    CREDENTIAL = 2
    PAYMENT_KEY = 3

    def dominance(self, other: Label) -> bool:
        """Return True IFF self ⊑ other (less-or-equal in the chain)."""
        return self.value <= other.value

    def join(self, other: Label) -> Label:
        """Least upper bound: the label that dominates both inputs.

        In a chain this is simply max(self, other) by level.
        """
        return self if self.value >= other.value else other

    def __repr__(self) -> str:
        return f"Label.{self.name}"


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
    """

    commitment: str | None
    label: Label
    origin_event_id: str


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
