//! Kani proof harnesses for the pure Rust Past-Time FO-LTL core.
//!
//! Anti-theater discipline:
//! - Never verify trivial boolean truth tables or hardcoded constants.
//! - Target real stateful properties of the streaming temporal engine:
//!   1. Incremental-vs-batch equivalence: the O(1)-per-entity streaming monitor
//!      produces the exact same verdict and minimal witness as a declarative
//!      reference evaluator over every symbolic trace up to bound `k`.
//!   2. Entity non-interference: an event for entity `A` cannot mutate monitor
//!      state or flip verdicts for entity `B` (`A != B`).
//!   3. Bounded-capacity fail-closed safety: state-table eviction never turns
//!      a violation into a false pass.
//! - Use fixed-capacity stack structures in the pure core (avoid `BTreeSet`
//!   in CBMC-verified paths so bounded model checking stays tractable).
//! - Every harness must include `kani::cover!` anti-vacuity checks and a
//!   documented mutation canary that fails when the guarded bug is injected.
//!
//! Run with: `cargo kani`

#![cfg(kani)]
