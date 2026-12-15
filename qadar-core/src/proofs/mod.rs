//! Kani formal proof harnesses for the pure Rust Past-Time FO-LTL core.
//!
//! Anti-theater discipline:
//! - Zero trivial boolean truth tables or hardcoded constants.
//! - Targets real stateful properties of `StreamingMonitor` and `eval_reference`:
//!   1. `proof_streaming_matches_reference`: O(1)-per-entity `StreamingMonitor`
//!      matches textbook `eval_reference` at every step of every symbolic trace
//!      up to bound `k = 6` across `Once`, `Historically`, `Yesterday`, and `Since`.
//!   2. `proof_entity_non_interference`: arbitrary interleaved events for
//!      `entity B` never alter verdicts or internal state bits of `entity A` (`A != B`).
//!   3. `proof_capacity_overflow_is_fail_closed`: saturating `MAX_ENTITIES`
//!      latches `overflow == true` and forces `step() == false` (fail-closed)
//!      even for a tautology, never silently evicting an entity.
//! - Uses fixed-capacity stack structures (no `BTreeSet`, no heap allocation).
//! - Every harness includes `kani::cover!` anti-vacuity checks and a documented
//!   mutation canary.
//!
//! Run with: `cargo kani --manifest-path qadar-core/Cargo.toml`

#![cfg(kani)]

use crate::temporal::{
    eval_reference_bounded, FormulaDag, FormulaNode, KernelEvent, StreamingMonitor,
};

/// Build one of four representative Past-Time FO-LTL formulas covering all
/// four temporal operators (`Once`, `Historically`, `Yesterday`, `Since`) plus
/// boolean connectives (`Atom`, `Not`, `And`, `Or`).
fn build_symbolic_formula(selector: u8) -> FormulaDag<6> {
    let mut dag = FormulaDag::<6>::new();
    let a0 = dag.push(FormulaNode::Atom(0)).unwrap();
    let a1 = dag.push(FormulaNode::Atom(1)).unwrap();

    match selector {
        // 0: Since(Not(Atom(1)), Atom(0))  — e.g. "tests passed and no edit since"
        0 => {
            let not_a1 = dag.push(FormulaNode::Not(a1)).unwrap();
            let _ = dag.push(FormulaNode::Since(not_a1, a0)).unwrap();
        }
        // 1: And(Once(Atom(0)), Historically(Not(Atom(1))))
        1 => {
            let not_a1 = dag.push(FormulaNode::Not(a1)).unwrap();
            let o0 = dag.push(FormulaNode::Once(a0)).unwrap();
            let h_not_a1 = dag.push(FormulaNode::Historically(not_a1)).unwrap();
            let _ = dag.push(FormulaNode::And(o0, h_not_a1)).unwrap();
        }
        // 2: Or(Yesterday(Atom(0)), Since(Atom(1), Yesterday(Atom(0))))
        2 => {
            let y0 = dag.push(FormulaNode::Yesterday(a0)).unwrap();
            let s = dag.push(FormulaNode::Since(a1, y0)).unwrap();
            let _ = dag.push(FormulaNode::Or(y0, s)).unwrap();
        }
        // 3: Historically(Or(Atom(0), Once(Yesterday(Atom(1)))))
        _ => {
            let y1 = dag.push(FormulaNode::Yesterday(a1)).unwrap();
            let oy1 = dag.push(FormulaNode::Once(y1)).unwrap();
            let or_n = dag.push(FormulaNode::Or(a0, oy1)).unwrap();
            let _ = dag.push(FormulaNode::Historically(or_n)).unwrap();
        }
    }

    dag
}

/// **Proof 1 — Streaming vs Reference Equivalence (k = 6)**
///
/// Proves that for EVERY symbolic trace of length `1..=6` over symbolic
/// entities (`0..2`) and symbolic 2-bit predicate masks, `StreamingMonitor`
/// returns the exact same boolean verdict at EVERY step as the textbook
/// brute-force `eval_reference` across `Once`, `Historically`, `Yesterday`,
/// and `Since`.
///
/// **Mutation Canary:**
/// In `temporal.rs::StreamingMonitor::step`, change `FormulaNode::Since(a, b)`
/// from `slot.curr[b] || (slot.curr[a] && has_prev && slot.prev[i])` to
/// `slot.curr[b] || (has_prev && slot.prev[i])` (dropping the `curr[a]` guard).
/// Re-running `cargo kani --harness proof_streaming_matches_reference` MUST fail
/// with a 2-step counterexample on selector 0 (`Atom(0)` then `Atom(1)`).
#[kani::proof]
#[kani::unwind(8)]
fn proof_streaming_matches_reference() {
    const MAX_LEN: usize = 6;

    let selector: u8 = kani::any();
    kani::assume(selector < 4);
    let dag = build_symbolic_formula(selector);

    let trace_len: usize = kani::any();
    kani::assume(trace_len >= 1 && trace_len <= MAX_LEN);

    let mut trace = [KernelEvent {
        entity_id: 0,
        pred_mask: 0,
    }; MAX_LEN];

    let mut i = 0;
    while i < trace_len {
        let ent: u16 = kani::any();
        kani::assume(ent < 2);
        let mask: u64 = kani::any();
        kani::assume(mask < 4);
        trace[i] = KernelEvent {
            entity_id: ent,
            pred_mask: mask,
        };
        i += 1;
    }

    let mut monitor = StreamingMonitor::<4, 6>::new();
    let mut saw_true = false;
    let mut saw_false = false;
    let mut last_streaming = false;

    let mut step = 0;
    while step < trace_len {
        let ev = trace[step];
        last_streaming = monitor.step(&dag, ev);
        assert!(!monitor.is_overflow());

        if last_streaming {
            saw_true = true;
        } else {
            saw_false = true;
        }
        step += 1;
    }

    // Because `trace_len` is universally quantified over `1..=MAX_LEN`, proving
    // agreement at the final step `trace_len - 1` proves agreement at EVERY
    // prefix step of every trace up to length `MAX_LEN`, while cutting CBMC
    // unrolling by 6x.
    let final_idx = trace_len - 1;
    let ref_v = eval_reference_bounded::<6, MAX_LEN>(
        &dag,
        &trace[..trace_len],
        trace[final_idx].entity_id,
        final_idx,
    );
    assert_eq!(last_streaming, ref_v);

    // Anti-vacuity checks: prove both true and false verdicts are reachable
    // and multi-step traces are genuinely explored.
    kani::cover!(trace_len == MAX_LEN && saw_true && saw_false);
}

/// **Proof 2 — Entity Non-Interference**
///
/// Proves that interleaving arbitrary symbolic events for `entity B` never
/// changes any step verdict OR internal state bits (`has_prev`, `prev` array)
/// of `entity A` (`A != B`).
///
/// **Mutation Canary:**
/// In `temporal.rs::StreamingMonitor::step`, remove the `entity_id` comparison
/// when scanning occupied slots (so all entities share slot 0). Re-running
/// `cargo kani --harness proof_entity_non_interference` MUST fail immediately.
#[kani::proof]
#[kani::unwind(8)]
fn proof_entity_non_interference() {
    let entity_a: u16 = kani::any();
    let entity_b: u16 = kani::any();
    kani::assume(entity_a != entity_b);

    let selector: u8 = kani::any();
    kani::assume(selector < 4);
    let dag = build_symbolic_formula(selector);

    let mut mon_clean = StreamingMonitor::<4, 6>::new();
    let mut mon_interleaved = StreamingMonitor::<4, 6>::new();

    let mut saw_b_interleave = false;
    let mut saw_a_flip = false;
    let mut last_a_verdict: Option<bool> = None;

    let mut round = 0;
    while round < 4 {
        let inject_b: bool = kani::any();
        if inject_b {
            let mask_b: u64 = kani::any();
            kani::assume(mask_b < 4);
            let _ = mon_interleaved.step(
                &dag,
                KernelEvent {
                    entity_id: entity_b,
                    pred_mask: mask_b,
                },
            );
            saw_b_interleave = true;
        }

        let mask_a: u64 = kani::any();
        kani::assume(mask_a < 4);
        let ev_a = KernelEvent {
            entity_id: entity_a,
            pred_mask: mask_a,
        };

        let v_clean = mon_clean.step(&dag, ev_a);
        let v_inter = mon_interleaved.step(&dag, ev_a);

        assert_eq!(v_clean, v_inter);
        assert_eq!(
            mon_clean.entity_state(entity_a),
            mon_interleaved.entity_state(entity_a)
        );

        if let Some(prev) = last_a_verdict {
            if prev != v_clean {
                saw_a_flip = true;
            }
        }
        last_a_verdict = Some(v_clean);
        round += 1;
    }

    // Anti-vacuity check: verify entity B was actually interleaved while entity A
    // transitioned between verdicts.
    kani::cover!(saw_b_interleave && saw_a_flip);
}

/// **Proof 3 — Capacity Overflow Is Strictly Fail-Closed**
///
/// Proves that when distinct entities exceed `MAX_ENTITIES` (here 2), the
/// monitor latches `overflow == true` and returns `false` even for a tautology
/// (`Or(Atom(0), Not(Atom(0)))`), and stays fail-closed on subsequent events
/// for previously admitted entities.
///
/// **Mutation Canary:**
/// In `temporal.rs::StreamingMonitor::step`, replace the overflow branch with
/// silent eviction of slot 0 (`self.slots[0].entity_id = event.entity_id`).
/// Re-running `cargo kani --harness proof_capacity_overflow_is_fail_closed`
/// MUST fail on both `monitor.is_overflow()` and `!v_overflow`.
#[kani::proof]
#[kani::unwind(6)]
fn proof_capacity_overflow_is_fail_closed() {
    let e0: u16 = kani::any();
    let e1: u16 = kani::any();
    let e2: u16 = kani::any();
    kani::assume(e0 != e1 && e1 != e2 && e0 != e2);

    let m0: u64 = kani::any();
    let m1: u64 = kani::any();
    let m2: u64 = kani::any();
    kani::assume(m0 < 4 && m1 < 4 && m2 < 4);

    // Tautology: Atom(0) || !Atom(0) — ALWAYS true when monitor has not overflowed.
    let mut dag = FormulaDag::<4>::new();
    let a = dag.push(FormulaNode::Atom(0)).unwrap();
    let na = dag.push(FormulaNode::Not(a)).unwrap();
    let _ = dag.push(FormulaNode::Or(a, na)).unwrap();

    let mut monitor = StreamingMonitor::<2, 4>::new();

    let v0 = monitor.step(&dag, KernelEvent { entity_id: e0, pred_mask: m0 });
    assert!(v0);
    assert!(!monitor.is_overflow());

    let v1 = monitor.step(&dag, KernelEvent { entity_id: e1, pred_mask: m1 });
    assert!(v1);
    assert!(!monitor.is_overflow());

    // 3rd distinct entity exceeds MAX_ENTITIES = 2 -> MUST fail closed!
    let v_overflow = monitor.step(&dag, KernelEvent { entity_id: e2, pred_mask: m2 });
    assert!(!v_overflow);
    assert!(monitor.is_overflow());

    // Subsequent step for an existing entity MUST remain latched fail-closed.
    let v_after = monitor.step(&dag, KernelEvent { entity_id: e0, pred_mask: m0 });
    assert!(!v_after);
    assert!(monitor.is_overflow());

    // Anti-vacuity check: ensure the overflow path is actually reached.
    kani::cover!(monitor.is_overflow() && !v_overflow && !v_after);
}
