//! The Label lattice — Denning product lattice, behavior-identical to
//! `qadar/domain.py::Label`.
//!
//! Mirror the AUTHORITATIVE Python semantics (read `qadar/domain.py` lines
//! 65-89 before changing anything here):
//!   - `join(a, b)`: component-wise **max** on `conf` AND `integ`,
//!     set-union on compartments. (Note: the Rust skill skeleton suggested
//!     `integ.min`, but the live Python uses `max` — behavior-identical wins.
//!     This is a LUB on a product lattice where higher == more sensitive on
//!     BOTH confidentiality and integrity.)
//!   - `dominated_by(a, b)` (a ⊑ b): `a.conf <= b.conf && a.integ <= b.integ
//!     && a.compartments ⊆ b.compartments`.
//!
//! Canonical form: compartments are stored as a [`BTreeSet<u32>`] (sorted,
//! deduped), so equality and dominance are order-independent — required for
//! deterministic hashing and Kani proofs.
//!
//! INVARIANT: never bake policy into `Ord`/`PartialOrd`. Dominance is an
//! explicit function (the lattice is a PARTIAL order — two labels with
//! disjoint compartments are incomparable).

use std::collections::BTreeSet;

use crate::types::Label;

impl Label {
    /// Construct a label, normalising compartments to canonical (sorted,
    /// deduped) form. Always prefer this over struct literal so the canonical
    /// invariant holds.
    pub fn new(conf: u16, integ: u16, compartments: impl IntoIterator<Item = u32>) -> Self {
        Self {
            conf,
            integ,
            compartments: compartments.into_iter().collect::<BTreeSet<u32>>(),
        }
    }

    /// Least upper bound: component-wise max on conf + integ, set-union on
    /// compartments. Behavior-identical to `qadar.domain.Label.join`.
    ///
    /// Mathematically `join(a, b)` is the smallest label that dominates both
    /// `a` and `b` (proved by [`crate::proofs`]).
    pub fn join(&self, other: &Label) -> Label {
        Label {
            conf: self.conf.max(other.conf),
            integ: self.integ.max(other.integ),
            compartments: self
                .compartments
                .union(&other.compartments)
                .copied()
                .collect(),
        }
    }

    /// `self ⊑ other` (self is dominated-by other): True iff self's data may
    /// safely flow into a context labelled `other`. Component-wise.
    /// Behavior-identical to `qadar.domain.Label.dominated_by`.
    pub fn dominated_by(&self, other: &Label) -> bool {
        self.conf <= other.conf && self.integ <= other.integ && self.compartments.is_subset(&other.compartments)
    }

    /// Backward-compat alias matching `qadar.domain.Label.dominance`.
    pub fn dominance(&self, other: &Label) -> bool {
        self.dominated_by(other)
    }
}

// ---------------------------------------------------------------------------
// Free-standing helpers (used by the engine + tests; keep thin).
// ---------------------------------------------------------------------------

/// Sorted union of two compartment sets, returned as a sorted Vec.
/// Useful at the FFI boundary where callers want a plain list.
pub fn sorted_union(a: &BTreeSet<u32>, b: &BTreeSet<u32>) -> Vec<u32> {
    a.union(b).copied().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lbl(conf: u16, integ: u16, comps: &[u32]) -> Label {
        Label::new(conf, integ, comps.iter().copied())
    }

    #[test]
    fn join_componentwise_max_on_conf_and_integ_and_union_on_compartments() {
        // Mirrors qadar/domain.py: PAYMENT_KEY.join(PII) => conf=3,integ=0,{payment_key,pii}
        let pk = lbl(3, 0, &[1]); // payment_key -> id 1
        let pii = lbl(2, 0, &[2]); // pii -> id 2
        let j = pk.join(&pii);
        assert_eq!(j.conf, 3);
        assert_eq!(j.integ, 0);
        assert_eq!(j.compartments.into_iter().collect::<Vec<_>>(), vec![1, 2]);
    }

    #[test]
    fn payment_key_and_pii_are_incomparable() {
        // The whole point of the product lattice: different compartments ⇒
        // neither dominates the other.
        let pk = lbl(3, 0, &[1]);
        let pii = lbl(2, 0, &[2]);
        assert!(!pk.dominated_by(&pii));
        assert!(!pii.dominated_by(&pk));
    }

    #[test]
    fn public_is_dominated_by_everything() {
        let public = lbl(0, 0, &[]);
        let pk = lbl(3, 0, &[1]);
        assert!(public.dominated_by(&pk));
    }

    #[test]
    fn dominance_is_reflexive() {
        let a = lbl(2, 1, &[3, 7]);
        assert!(a.dominated_by(&a));
    }

    #[test]
    fn join_dominates_both_inputs() {
        let a = lbl(2, 1, &[1]);
        let b = lbl(1, 3, &[2]);
        let j = a.join(&b);
        assert!(a.dominated_by(&j));
        assert!(b.dominated_by(&j));
    }

    #[test]
    fn join_is_idempotent() {
        let a = lbl(2, 1, &[1, 4]);
        assert_eq!(a.join(&a), a);
    }
}
