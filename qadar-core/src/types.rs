//! Domain types — FFI-safe structs shared across the pure core.
//!
//! These mirror `qadar/domain.py` field-for-field so the PyO3 boundary is a
//! transparent dict↔struct translation. They take/return plain Rust types and
//! have ZERO PyO3 dependency, so Kani can verify the core without the FFI.
//!
//! Determinism law: every collection whose iteration order can reach an output
//! or a hash is ordered (BTreeMap/BTreeSet/sorted Vec). See skill §1.

use std::collections::BTreeSet;

/// A lattice element encoding the sensitivity of data.
///
/// Product lattice (Denning), mirroring `qadar/domain.py::Label` EXACTLY:
///   - `conf`: confidentiality  (0=public, 1=internal, 2=sensitive, 3=secret)
///   - `integ`: integrity       (0=untrusted, 1=user, 2=system, 3=authority)
///   - `compartments`: data-class ids, stored SORTED + deduped (canonical form)
///
/// Compartments are interned to stable `u32` ids at the boundary so equality,
/// hashing, and dominance never depend on string ordering. In the pure core we
/// compare them as ordered sequences.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Label {
    pub conf: u16,
    pub integ: u16,
    pub compartments: BTreeSet<u32>,
}

impl Label {
    /// The maximally-sensitive top element (fail-closed default).
    /// Used when an input cannot be classified: unknown ⇒ most sensitive.
    pub fn top() -> Self {
        Self {
            conf: u16::MAX,
            integ: u16::MAX,
            compartments: BTreeSet::new(),
        }
    }
}

/// A sensitivity label (+ optional value commitment) attached to an event.
///
/// `commitment == None`  → 🟡 label-only taint (no concrete value matched).
/// `commitment == Some(h)` → 🔴 value-committed taint (concrete secret observed).
///
/// Mirrors `qadar/domain.py::Taint`. `origin_event_id` is the event id where
/// the taint was born (an interned u32 index, see [`crate::taint::TaintEngine`]).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Taint {
    pub commitment: Option<String>,
    pub label: Label,
    pub origin_event_id: u32,
    pub birth_method: String,
}

/// Tier of a finding — the three contracted values (§1).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Tier {
    Confirmed,
    Possible,
    ContractViolation,
}

impl Tier {
    /// Stable string value, identical to `qadar.domain.Tier.value`.
    pub fn as_str(self) -> &'static str {
        match self {
            Tier::Confirmed => "CONFIRMED",
            Tier::Possible => "POSSIBLE",
            Tier::ContractViolation => "CONTRACT_VIOLATION",
        }
    }
}

/// A surfaced detection — either a dataflow leak or a contract violation.
///
/// Mirrors `qadar/domain.py::Finding`. `data_class` is set for
/// CONFIRMED/POSSIBLE; `contract_id` for CONTRACT_VIOLATION (mutually exclusive).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Finding {
    pub finding_id: String,
    pub tier: Tier,
    pub source_ref: u32,
    pub sink_ref: u32,
    pub severity: u16,
    /// Deterministic evidence map (keys sorted on emit).
    pub evidence: Vec<(String, String)>,
}
