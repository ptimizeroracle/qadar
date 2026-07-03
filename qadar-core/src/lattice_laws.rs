//! Lattice-law property tests (proptest).
//!
//! The lattice algebra (commutativity, associativity, idempotence, upper-bound,
//! dominance laws) is a classic fit for property-based testing: proptest
//! enumerates 10,000s of random labels — far more than CBMC's bounded symbolic
//! domain — and shrinks failures to minimal counterexamples. The INV1/INV5
//! *security* invariants (no-silent-miss, two-tier correctness) are proved
//! bit-precisely by Kani in `proofs/mod.rs`; the lattice *algebra* is verified
//! here. This split is the standard Rust approach: BMC for crux safety
//! properties, proptest for algebraic laws.
//!
//! Run with:  cargo test --lib

use crate::types::Label;

use proptest::prelude::*;

proptest::proptest! {
    #![proptest_config(proptest::test_runner::Config { cases: 10_000, ..Default::default() })]

    // Laws of a join-semilattice (LUB) + partial order.

    #[test]
    fn prop_join_commutative(a in any_label(), b in any_label()) {
        prop_assert_eq!(a.join(&b), b.join(&a));
    }

    #[test]
    fn prop_join_associative(
        a in any_label(), b in any_label(), c in any_label()
    ) {
        prop_assert_eq!(a.join(&b).join(&c), a.join(&b.join(&c)));
    }

    #[test]
    fn prop_join_idempotent(a in any_label()) {
        prop_assert_eq!(a.join(&a), a);
    }

    #[test]
    fn prop_join_is_upper_bound(a in any_label(), b in any_label()) {
        let j = a.join(&b);
        // join dominates both inputs (it is the least upper bound).
        prop_assert!(a.dominated_by(&j), "a must be dominated by join(a,b)");
        prop_assert!(b.dominated_by(&j), "b must be dominated by join(a,b)");
    }

    #[test]
    fn prop_dominance_reflexive(a in any_label()) {
        prop_assert!(a.dominated_by(&a));
    }

    #[test]
    fn prop_dominance_transitive(
        a in any_label(), extra_ab in any_label(), extra_bc in any_label()
    ) {
        // Construct b = join(a, extra_ab) so a ⊑ b, and c = join(b, extra_bc)
        // so b ⊑ c. Then transitivity requires a ⊑ c. This avoids the
        // "too many rejects" problem of filtering random triples by dominance
        // (which is sparse in the lattice).
        let b = a.join(&extra_ab);
        let c = b.join(&extra_bc);
        prop_assert!(a.dominated_by(&b), "construction: a ⊑ b");
        prop_assert!(b.dominated_by(&c), "construction: b ⊑ c");
        prop_assert!(a.dominated_by(&c), "transitivity: a ⊑ c");
    }

    #[test]
    fn prop_join_consistent_with_dominance(a in any_label(), b in any_label()) {
        // a ⊑ b  ⇔  a.join(b) == b
        let dom = a.dominated_by(&b);
        let joined = a.join(&b);
        prop_assert_eq!(dom, joined == b);
    }
}

/// Strategy: a label with conf/integ in the real domain (0..=3) and a small
/// compartment set (0..=3 ids). This covers every label Qadar constructs at
/// runtime (the Python `Label` uses the same small integer domain).
fn any_label() -> impl proptest::strategy::Strategy<Value = Label> {
    use proptest::prelude::*;
    (
        0u16..=3,          // conf
        0u16..=3,          // integ
        proptest::collection::btree_set(0u32..=3, 0..=3), // compartments
    )
        .prop_map(|(conf, integ, comps)| Label { conf, integ, compartments: comps })
}
