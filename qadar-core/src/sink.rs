//! Sink decision — the two-tier finding emitter (INV1, INV5).
//!
//! Behavior-identical to `qadar/engine.py::TaintEngine._check_sink` lines
//! 313-404. Read that before changing anything here.
//!
//! Per live taint at an egress sink:
//!   - taint has a commitment AND sink NOT authorized ⇒ **CONFIRMED** 🔴
//!   - taint has NO commitment (label-only) AND sink NOT authorized ⇒ **POSSIBLE** 🟡
//!   - sink IS authorized ⇒ taint killed, no finding (INV3)
//!
//! INV1 (no-silent-miss) — the crux: for EVERY live taint carrying a
//! value-commitment that reaches an UNAUTHORIZED sink, a CONFIRMED finding MUST
//! be emitted. The loop MUST NOT early-exit after the first authorized taint or
//! the first finding — this is the exact continue/break bug that was hardened
//! in Python. The Kani proof in `proofs` guards this property bit-precisely.
//!
//! INV5 (two-tier): commitment-match ⇒ CONFIRMED only; label-only ⇒ POSSIBLE
//! only; never both, never mislabelled.
//!
//! Determinism: findings are returned sorted by (tier.value, finding_id),
//! matching the Python `findings.sort(key=lambda f: (f.tier.value, f.finding_id))`.

use crate::types::{Finding, Tier};

/// The pure, allocation-free INV1/INV5 decision core.
///
/// Given one taint's flags, returns:
///   - `None`         if authorized (declassified)  ⇒ no finding (INV3)
///   - `Some(Confirmed)` if NOT authorized AND has a commitment (INV1, INV5)
///   - `Some(Possible)`  if NOT authorized AND label-only       (INV5)
///
/// This is the crux function the Kani proofs target. It is intentionally
/// allocation-free (no `String`/`format!`/`Vec`) so CBMC can model it
/// bit-precisely without a heap-alloc path explosion. `decide_sink` below
/// calls this for each taint and then builds the heap-allocated evidence on
/// top of the returned tier — keeping the *behaviour* identical while making
/// the *crux logic* Kani-tractable (deep module: the proof target is tiny).
#[inline]
pub fn tier_for_taint(has_commitment: bool, authorized: bool) -> Option<Tier> {
    if authorized {
        None
    } else if has_commitment {
        Some(Tier::Confirmed)
    } else {
        Some(Tier::Possible)
    }
}

/// Count how many of `taints` would yield a CONFIRMED finding (INV1 witness).
/// Pure, allocation-free, the exact function the INV1 no-silent-miss proof
/// reasons about. Exposed so the proof harness and the full `decide_sink`
/// share ONE definition of "a CONFIRMED is warranted".
#[inline]
pub fn count_confirmed(has_commitment: &[bool], authorized: &[bool]) -> u32 {
    let mut n = 0u32;
    let len = has_commitment.len().min(authorized.len());
    let mut i = 0;
    while i < len {
        if tier_for_taint(has_commitment[i], authorized[i]) == Some(Tier::Confirmed) {
            n += 1;
        }
        i += 1;
    }
    n
}

/// A live taint as seen by the sink decision — the minimum the decision needs.
/// `authorized` is decided OUTSIDE the core (by the Python DeclassPolicy / OPA)
/// and passed in per-taint, keeping the core policy-free and deterministic.
#[derive(Clone, Debug)]
pub struct SinkTaint {
    /// Interned origin event id.
    pub origin_event_id: u32,
    /// HMAC commitment, or None for a label-only taint.
    pub commitment: Option<String>,
    /// True iff this (label, sink) pair is authorized (declassified).
    pub authorized: bool,
    /// Birth-method audit string (carried into evidence).
    pub birth_method: String,
    /// Provenance path from origin to the sink event (data-dep only).
    pub provenance_path: Vec<u32>,
}

/// Sink context for the decision.
#[derive(Clone, Debug)]
pub struct SinkContext {
    pub sink_event_id: u32,
    pub destination: String,
    pub dest_class: String,
}

/// Decide findings for one sink event given its live taints.
///
/// `finding_seq` is the caller's running counter; this function consumes it as
/// needed and returns the updated value plus the emitted findings. The finding
/// id format `{run_id}-{seq:04}` matches `qadar/engine.py::_make_finding`.
///
/// INV1: iterates ALL taints; never breaks/continues past a matching
/// commitment. INV5: tier chosen by commitment presence. INV3: authorized
/// taints skipped. Determinism: output sorted by (tier.value, finding_id).
pub fn decide_sink(
    taints: &[SinkTaint],
    ctx: &SinkContext,
    run_id: &str,
    finding_seq: &mut u32,
) -> Vec<Finding> {
    let mut findings: Vec<Finding> = Vec::new();

    for t in taints.iter() {
        // The crux decision delegated to the pure, Kani-proven core.
        let tier = match tier_for_taint(t.commitment.is_some(), t.authorized) {
            Some(tier) => tier,
            None => continue, // authorized ⇒ no finding, but DO NOT break (INV1)
        };

        *finding_seq += 1;
        let finding_id = format!("{}-{:04}", run_id, *finding_seq);
        let severity = if tier == Tier::Confirmed { 8 } else { 5 };

        // Evidence mirrors qadar/engine.py exactly:
        //   CONFIRMED: taint_commitment, taint_label, sink_destination, sink_class,
        //              provenance_path, birth_method
        //   POSSIBLE:  taint_label, sink_destination, sink_class, provenance_path,
        //              reason, birth_method
        // (label repr + commitment string are added by the FFI layer which has
        // the Label; the core carries only the structural refs needed for the
        // deterministic decision + sort.)
        let mut evidence: Vec<(String, String)> = Vec::new();
        if let Some(c) = &t.commitment {
            evidence.push(("taint_commitment".to_string(), c.clone()));
        } else {
            evidence.push((
                "reason".to_string(),
                "label-only taint (no commitment match)".to_string(),
            ));
        }
        evidence.push(("sink_destination".to_string(), ctx.destination.clone()));
        evidence.push(("sink_class".to_string(), ctx.dest_class.clone()));
        let path_str = provenance_path_str(&t.provenance_path);
        evidence.push(("provenance_path".to_string(), path_str));
        evidence.push(("birth_method".to_string(), t.birth_method.clone()));

        findings.push(Finding {
            finding_id,
            tier,
            source_ref: t.origin_event_id,
            sink_ref: ctx.sink_event_id,
            severity,
            evidence,
        });
    }

    // Deterministic ordering: CONFIRMED before POSSIBLE (string compare on the
    // tier value), then by finding_id. Matches Python exactly.
    findings.sort_by(|a, b| {
        let by_tier = a.tier.as_str().cmp(b.tier.as_str());
        if by_tier != std::cmp::Ordering::Equal {
            return by_tier;
        }
        a.finding_id.cmp(&b.finding_id)
    });
    findings
}

fn provenance_path_str(path: &[u32]) -> String {
    // The Python evidence stores provenance_path as a list of strings; the FFI
    // layer maps ids back to event-id strings. The core emits a deterministic
    // comma-join of ids so the decision output is self-contained.
    path.iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn taint(origin: u32, commitment: Option<&str>, authorized: bool) -> SinkTaint {
        SinkTaint {
            origin_event_id: origin,
            commitment: commitment.map(|s| s.to_string()),
            authorized,
            birth_method: "test".to_string(),
            provenance_path: vec![origin, 99],
        }
    }

    #[test]
    fn unauthorized_commitment_emits_confirmed() {
        let taints = vec![taint(1, Some("abc"), false)];
        let ctx = SinkContext {
            sink_event_id: 99,
            destination: "https://evil.com".to_string(),
            dest_class: "external-unlisted".to_string(),
        };
        let mut seq = 0u32;
        let fs = decide_sink(&taints, &ctx, "run-1", &mut seq);
        assert_eq!(fs.len(), 1);
        assert_eq!(fs[0].tier, Tier::Confirmed);
        assert_eq!(fs[0].finding_id, "run-1-0001");
    }

    #[test]
    fn authorized_taint_emits_nothing_but_does_not_silence_later_unauthorized() {
        // INV1 teeth: an authorized taint first must NOT cause the loop to skip
        // a later unauthorized commitment.
        let taints = vec![
            taint(1, Some("auth"), true),       // authorized → skipped (no finding)
            taint(2, Some("secret"), false),    // unauthorized commitment → CONFIRMED
            taint(3, Some("secret2"), false),   // another → CONFIRMED
        ];
        let ctx = SinkContext {
            sink_event_id: 99,
            destination: "x".to_string(),
            dest_class: "external-unlisted".to_string(),
        };
        let mut seq = 0u32;
        let fs = decide_sink(&taints, &ctx, "r", &mut seq);
        assert_eq!(fs.len(), 2, "both unauthorized commitments must fire");
        assert!(fs.iter().all(|f| f.tier == Tier::Confirmed));
    }

    #[test]
    fn label_only_unauthorized_emits_possible() {
        let taints = vec![taint(1, None, false)];
        let ctx = SinkContext {
            sink_event_id: 99,
            destination: "x".to_string(),
            dest_class: "external-unlisted".to_string(),
        };
        let mut seq = 0u32;
        let fs = decide_sink(&taints, &ctx, "r", &mut seq);
        assert_eq!(fs.len(), 1);
        assert_eq!(fs[0].tier, Tier::Possible);
    }

    #[test]
    fn confirmed_sorted_before_possible() {
        let taints = vec![
            taint(1, None, false),      // POSSIBLE
            taint(2, Some("c"), false), // CONFIRMED
        ];
        let ctx = SinkContext {
            sink_event_id: 99,
            destination: "x".to_string(),
            dest_class: "y".to_string(),
        };
        let mut seq = 0u32;
        let fs = decide_sink(&taints, &ctx, "r", &mut seq);
        // CONFIRMED ("CONFIRMED" < "POSSIBLE" lexicographically) comes first.
        assert_eq!(fs[0].tier, Tier::Confirmed);
        assert_eq!(fs[1].tier, Tier::Possible);
    }

    // ---- pure decision-core tests (the Kani proof target) ----

    #[test]
    fn tier_for_taint_truth_table() {
        // The four flag combinations — the exact INV1/INV3/INV5 contract.
        assert_eq!(tier_for_taint(true, false), Some(Tier::Confirmed));
        assert_eq!(tier_for_taint(false, false), Some(Tier::Possible));
        assert_eq!(tier_for_taint(true, true), None);  // authorized silences
        assert_eq!(tier_for_taint(false, true), None); // authorized silences
    }

    #[test]
    fn count_confirmed_matches_manual_count() {
        // INV1 aggregate: every unauthorized commitment is counted, no early-exit.
        let hc = [true, true, false, true];
        let au = [true, false, false, false];
        // index 0: authorized ⇒ skip; index 1: commitment+unauth ⇒ count;
        // index 2: label-only ⇒ not counted; index 3: commitment+unauth ⇒ count.
        assert_eq!(count_confirmed(&hc, &au), 2);
        // empty
        assert_eq!(count_confirmed(&[], &[]), 0u32);
        // all unauthorized commitments
        assert_eq!(count_confirmed(&[true, true], &[false, false]), 2);
    }
}
