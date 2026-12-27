//! Kani formal proof harnesses for the pure Rust Past-Time FO-LTL core.
//!
//! Anti-theater discipline:
//! - Zero trivial boolean truth tables or hardcoded constants.
//! - Targets real stateful properties of `StreamingMonitor` and `eval_reference`:
//!   1. `proof_streaming_matches_reference` (Proof Class 2 — bounded oracle
//!      equivalence, `k <= 6`): O(1)-per-entity `StreamingMonitor` matches the
//!      independent textbook quantifier oracle `eval_reference_bounded` at every
//!      step of every symbolic trace up to bound `k = 6` across `Once`,
//!      `Historically`, `Yesterday`, and `Since`.
//!   2. `proof_entity_non_interference` (Proof Class 2 — bounded `4` rounds):
//!      arbitrary interleaved events for `entity B` never alter verdicts or
//!      internal state bits of `entity A` (`A != B`).
//!   3. `proof_capacity_overflow_is_fail_closed` (Proof Class 2 — bounded):
//!      saturating `MAX_ENTITIES` latches `overflow == true` and forces
//!      `step() == false` (fail-closed) even for a tautology, never silently
//!      evicting an entity.
//!   4. `proof_verify_gate_fail_closed_and_cwe915_clamping` (Proof Class 1 /
//!      bounded composition): the production authorization-gate kernel
//!      (`evaluate_attestation_admission`) is strictly fail-closed and
//!      biconditional across all 9 symbolic inputs, CWE-915 clamping
//!      (`clamp_context_trust_tier`) never yields `VerifiedSig`, and neither a
//!      rejected attestation nor an untrusted context event can flip a
//!      `require_verified_sig` `StreamingMonitor` rule from `false` to `true`.
//!   5. `proof_inductive_temporal_transition_laws_unbounded` (Proof Class 1 —
//!      code-to-recurrence faithfulness): from ANY symbolic prior entity state
//!      `(has_prev, prev: [bool; 6])` and ANY symbolic incoming event, proves
//!      one-step code-to-recurrence faithfulness for all 8 operators, zero stale
//!      trailing slot state, and panic/overflow freedom. Paired with Proof #1's
//!      bounded (`k <= 6`) equivalence against the independent textbook
//!      quantifier oracle (Proof #5 alone is NOT an independent unbounded
//!      quantifier theorem).
//! - Uses fixed-capacity stack structures (no `BTreeSet`, no heap allocation).
//! - Every harness includes `kani::cover!` reachability checks, a documented
//!   mutation canary, and a compile-gated KaPilot vacuity probe
//!   (`#[cfg(vacuity_probe)] assert!(false);`).
//!
//! Run with: `cargo kani --manifest-path qadar-core/Cargo.toml`

#![cfg(kani)]

use crate::ir::TrustTier;
use crate::temporal::{
    eval_reference_bounded, FormulaDag, FormulaNode, KernelEvent, StreamingMonitor,
};
use crate::verify::{clamp_context_trust_tier, evaluate_attestation_admission};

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
    #[cfg(vacuity_probe)]
    assert!(false);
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
    #[cfg(vacuity_probe)]
    assert!(false);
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
    #[cfg(vacuity_probe)]
    assert!(false);
}

/// **Proof 4 — Authorization-Gate Fail-Closed & CWE-915 Clamping**
///
/// Proves symbolically for ALL inputs to the production authorization-gate
/// kernel in `verify.rs`:
/// 1. `evaluate_attestation_admission` ALWAYS returns `Err(...)` if any single
///    precondition fails (untrusted issuer, invalid signature, `exp <= now_epoch`,
///    missing nonce, replayed nonce, mismatched `action_hash`, or required-but-
///    mismatched `state_hash`), and returns `Ok(())` IFF every precondition
///    holds simultaneously.
/// 2. `clamp_context_trust_tier(claimed)` NEVER returns `TrustTier::VerifiedSig`
///    for any symbolic `TrustTier` variant (CWE-915 mass-assignment defense).
/// 3. Composed with a 2-step `StreamingMonitor` executing a `require_verified_sig`
///    rule (`Once(Atom(0))`), neither a rejected attestation nor an untrusted
///    context event can ever flip the verdict from `false` to `true`.
///
/// **Mutation Canary:**
/// In `verify.rs::evaluate_attestation_admission`, change `if exp <= now_epoch`
/// to `if exp < now_epoch` (off-by-one boundary bug), OR in
/// `verify.rs::clamp_context_trust_tier`, return `claimed` unchanged.
/// Re-running `cargo kani --harness proof_verify_gate_fail_closed_and_cwe915_clamping`
/// MUST fail immediately with a counterexample.
#[kani::proof]
#[kani::unwind(6)]
fn proof_verify_gate_fail_closed_and_cwe915_clamping() {
    let issuer_trusted: bool = kani::any();
    let key_revoked: bool = kani::any();
    let sig_valid: bool = kani::any();
    let exp: u64 = kani::any();
    let now_epoch: u64 = kani::any();
    let max_ttl_active: bool = kani::any();
    let max_ttl_secs: u64 = kani::any();
    let aud_matches: bool = kani::any();
    let nonce_present: bool = kani::any();
    let nonce_replayed: bool = kani::any();
    let action_hash_required: bool = kani::any();
    let action_hash_matches: bool = kani::any();
    let state_hash_required: bool = kani::any();
    let state_hash_matches: bool = kani::any();

    let decision = evaluate_attestation_admission(
        issuer_trusted,
        key_revoked,
        sig_valid,
        exp,
        now_epoch,
        max_ttl_active,
        max_ttl_secs,
        aud_matches,
        nonce_present,
        nonce_replayed,
        action_hash_required,
        action_hash_matches,
        state_hash_required,
        state_hash_matches,
    );

    let ttl_ok = !max_ttl_active || (exp > now_epoch && (exp - now_epoch) <= max_ttl_secs);
    let all_preconditions_hold = issuer_trusted
        && !key_revoked
        && sig_valid
        && aud_matches
        && (exp > now_epoch)
        && ttl_ok
        && nonce_present
        && !nonce_replayed
        && (!action_hash_required || action_hash_matches)
        && (!state_hash_required || state_hash_matches);

    // Every single failure condition must fail closed (Err).
    if !issuer_trusted
        || key_revoked
        || !sig_valid
        || !aud_matches
        || exp <= now_epoch
        || !ttl_ok
        || !nonce_present
        || nonce_replayed
        || (action_hash_required && !action_hash_matches)
        || (state_hash_required && !state_hash_matches)
    {
        assert!(decision.is_err());
    }

    // Revoked key on a trusted issuer MUST return Err(AdmissionRejection::KeyRevoked).
    if issuer_trusted && key_revoked {
        assert_eq!(decision, Err(crate::verify::AdmissionRejection::KeyRevoked));
    }

    // Exact biconditional: Ok(()) holds IFF every precondition holds simultaneously.
    assert_eq!(decision.is_ok(), all_preconditions_hold);

    // CWE-915 clamping across all symbolic TrustTier variants.
    let tier_tag: u8 = kani::any();
    kani::assume(tier_tag < 4);
    let claimed_tier = match tier_tag {
        0 => TrustTier::VerifiedSig,
        1 => TrustTier::User,
        2 => TrustTier::System,
        _ => TrustTier::Untrusted,
    };
    let clamped_tier = clamp_context_trust_tier(claimed_tier);
    assert!(clamped_tier != TrustTier::VerifiedSig);
    if claimed_tier == TrustTier::VerifiedSig {
        assert_eq!(clamped_tier, TrustTier::Untrusted);
    } else {
        assert_eq!(clamped_tier, claimed_tier);
    }

    // Compose with a 2-step StreamingMonitor enforcing `Once(Atom(0))`,
    // where Atom(0) is a `require_verified_sig` attestation predicate
    // (bit 0 holds iff event trust_tier == TrustTier::VerifiedSig).
    let mut dag = FormulaDag::<4>::new();
    let verified_att = dag.push(FormulaNode::Atom(0)).unwrap();
    let _ = dag.push(FormulaNode::Once(verified_att)).unwrap();

    let entity_id: u16 = kani::any();

    // Path A: Untrusted context event (after CWE-915 clamping) followed by target action.
    let mut ctx_monitor = StreamingMonitor::<2, 4>::new();
    let ctx_mask: u64 = if clamped_tier == TrustTier::VerifiedSig {
        1
    } else {
        0
    };
    let v_ctx_step1 = ctx_monitor.step(
        &dag,
        KernelEvent {
            entity_id,
            pred_mask: ctx_mask,
        },
    );
    let v_ctx_target = ctx_monitor.step(
        &dag,
        KernelEvent {
            entity_id,
            pred_mask: 0,
        },
    );
    assert!(!v_ctx_step1);
    assert!(!v_ctx_target);

    // Path B: Attestation gated by `evaluate_attestation_admission`, followed by target action.
    let mut att_monitor = StreamingMonitor::<2, 4>::new();
    if decision.is_ok() {
        // Admitted attestation carries TrustTier::VerifiedSig -> Atom(0) holds.
        let v_att_step1 = att_monitor.step(
            &dag,
            KernelEvent {
                entity_id,
                pred_mask: 1,
            },
        );
        assert!(v_att_step1);
    }
    let v_att_target = att_monitor.step(
        &dag,
        KernelEvent {
            entity_id,
            pred_mask: 0,
        },
    );
    // A rejected attestation can NEVER flip the rule from false to true.
    if decision.is_err() {
        assert!(!v_att_target);
    }
    assert_eq!(v_att_target, all_preconditions_hold);

    // Anti-vacuity checks: prove both admission and rejection paths plus
    // audience mismatch, TTL cap, action_hash enforcement, and CWE-915 clamping
    // are genuinely reachable.
    kani::cover!(decision.is_ok() && v_att_target);
    kani::cover!(decision.is_err() && !v_att_target);
    kani::cover!(matches!(decision, Err(crate::verify::AdmissionRejection::KeyRevoked)));
    kani::cover!(matches!(decision, Err(crate::verify::AdmissionRejection::AudienceMismatch)));
    kani::cover!(matches!(decision, Err(crate::verify::AdmissionRejection::TtlExceeded)));
    kani::cover!(matches!(decision, Err(crate::verify::AdmissionRejection::ActionHashMismatch)));
    kani::cover!(
        claimed_tier == TrustTier::VerifiedSig
            && clamped_tier == TrustTier::Untrusted
            && !v_ctx_target
    );
    #[cfg(vacuity_probe)]
    assert!(false);
}

/// **Proof 5 — One-Step Code-to-Recurrence Faithfulness & Zero Stale State (Proof Class 1)**
///
/// Proves code-to-recurrence faithfulness, zero stale trailing slot state, and
/// panic/overflow freedom for `StreamingMonitor::step` from ANY symbolic prior
/// entity state `(has_prev, prev: [bool; 6])` and ANY symbolic incoming event:
/// - **Base case (`has_prev == false`, `k = 0`):** verifies the first-step
///   boundary recurrence (`Yesterday = false`, `Once(a) = curr[a]`,
///   `Historically(a) = curr[a]`, `Since(a, b) = curr[b]`).
/// - **Step case (`has_prev == true`, arbitrary `prev: [bool; 6]`):** verifies
///   every active node `i < dag.len()` obeys the Past-Time FO-LTL recurrence:
///   - `Atom(p)` == `ev.holds(p)`
///   - `Not(a)` == `!curr[a]`
///   - `And(a, b)` == `curr[a] && curr[b]`
///   - `Or(a, b)` == `curr[a] || curr[b]`
///   - `Yesterday(a)` == `has_prev && prev[a]`
///   - `Once(a)` == `curr[a] || (has_prev && prev[i])`
///   - `Historically(a)` == `curr[a] && (!has_prev || prev[i])`
///   - `Since(a, b)` == `curr[b] || (curr[a] && has_prev && prev[i])`
///   - `has_prev' == true`, `prev' == curr`, `verdict == curr[dag.root()]`, and
///     all inactive trailing slots `j >= dag.len()` are cleared to `false`.
///
/// **Proof-Class Honesty:** This harness is Proof Class 1 (code-to-recurrence
/// faithfulness over arbitrary prior state). It is paired with Proof #1's
/// Proof Class 2 bounded equivalence against the independent textbook
/// quantifier oracle (`eval_reference_bounded`, `k <= 6`), and is not claimed
/// by itself as an independent unbounded quantifier theorem.
///
/// **Mutation Canary:**
/// In `temporal.rs::StreamingMonitor::step`, change `FormulaNode::Historically(a)`
/// to `curr[a] && (has_prev && prev[i])` (breaking the `k = 0` base case) OR drop
/// `curr[a]` from `FormulaNode::Since(a, b)`. Re-running
/// `cargo kani --harness proof_inductive_temporal_transition_laws_unbounded`
/// MUST fail immediately with a counterexample.
#[kani::proof]
#[kani::unwind(8)]
fn proof_inductive_temporal_transition_laws_unbounded() {
    let selector: u8 = kani::any();
    kani::assume(selector < 4);
    let dag = build_symbolic_formula(selector);

    let entity_id: u16 = kani::any();
    let has_prev: bool = kani::any();
    let prev: [bool; 6] = kani::any();

    let pred_mask: u64 = kani::any();
    let ev = KernelEvent {
        entity_id,
        pred_mask,
    };

    let mut monitor = StreamingMonitor::<2, 6>::from_single_entity_state(entity_id, has_prev, prev);
    let verdict = monitor.step(&dag, ev);

    assert!(!monitor.is_overflow());

    let (has_prev_after, curr) = monitor
        .entity_state(entity_id)
        .expect("entity slot must remain occupied after step");

    // Post-transition state invariants: `has_prev' == true` and `prev' == curr`.
    assert!(has_prev_after);
    assert_eq!(verdict, curr[dag.root()]);

    // Verify exact inductive transition equation for EVERY active DAG node.
    let mut i = 0;
    while i < dag.len() {
        let expected = match dag.node(i) {
            FormulaNode::Atom(p) => ev.holds(p),
            FormulaNode::Not(a) => !curr[a],
            FormulaNode::And(a, b) => curr[a] && curr[b],
            FormulaNode::Or(a, b) => curr[a] || curr[b],
            FormulaNode::Yesterday(a) => has_prev && prev[a],
            FormulaNode::Once(a) => curr[a] || (has_prev && prev[i]),
            FormulaNode::Historically(a) => curr[a] && (!has_prev || prev[i]),
            FormulaNode::Since(a, b) => curr[b] || (curr[a] && has_prev && prev[i]),
        };
        assert_eq!(curr[i], expected);
        i += 1;
    }

    // Verify inactive trailing slots are cleared to false (no stale state leakage).
    let mut j = dag.len();
    while j < 6 {
        assert!(!curr[j]);
        j += 1;
    }

    // Anti-vacuity checks: prove both base case (k = 0) and inductive step (k >= 1)
    // reach both `true` and `false` root verdicts across the symbolic DAGs.
    kani::cover!(!has_prev && verdict);
    kani::cover!(!has_prev && !verdict);
    kani::cover!(has_prev && verdict);
    kani::cover!(has_prev && !verdict);
    #[cfg(vacuity_probe)]
    assert!(false);
}
