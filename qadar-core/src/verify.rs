//! Proof-Carrying Action (PCA) Verifier (§2.2 of `docs/PLAN.md`).
//!
//! Runs on the receiving effect server (`deploy`, `refund`, `wire`, `merge`,
//! `delete_db`) before executing any side effect. Enforces all 5 fail-closed
//! rules:
//! 1. Signature & issuer public-key pinning (`trusted_issuers`).
//! 2. Expiry (`payload.exp <= now_epoch` rejected).
//! 3. Replay protection (duplicate `(issuer, nonce)` inside bundle or in
//!    `consumed_nonces` rejected).
//! 4. State-hash binding (`rule.match_state_hash == true` requires non-empty
//!    equality between attestation `state_hash` and target action `state_hash`).
//! 5. Past-Time FO-LTL temporal contract verification over the validated
//!    attestations + proposed target action event.

use std::collections::{BTreeMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::attestation::{verify_attestation, AttestationError, SignedAttestation};
use crate::ir::{CanonicalEvent, EventKind, EventStatus, TrustTier};
use crate::temporal::{evaluate_trace_rules, RuleSpec, RuleViolation};

fn default_target_event_id() -> String {
    "target_action".to_string()
}

/// Proposed side-effecting tool action to authorize.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetAction {
    pub tool: String,
    pub entity_key: String,
    #[serde(default)]
    pub state_hash: String,
    #[serde(default)]
    pub run_id: String,
    #[serde(default = "default_target_event_id")]
    pub event_id: String,
    #[serde(default)]
    pub action_hash: String,
}

/// Complete verification request passed to [`verify_action`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyActionRequest {
    /// Pinned issuer public keys: `issuer_id -> 32-byte Ed25519 public key hex`.
    pub trusted_issuers: BTreeMap<String, String>,
    /// Signed capability attestations carried by the untrusted agent/harness.
    #[serde(default)]
    pub attestations: Vec<SignedAttestation>,
    /// Target side-effect action being requested.
    pub target_action: TargetAction,
    /// Temporal policy rules that must all pass before the action is allowed.
    pub rules: Vec<RuleSpec>,
    /// Current Unix epoch seconds for expiry checks (`exp <= now_epoch` rejected).
    pub now_epoch: u64,
    /// Optional already-consumed `(issuer, nonce)` pairs for cross-bundle replay protection.
    #[serde(default)]
    pub consumed_nonces: Vec<(String, String)>,
    /// Optional untrusted context events (e.g. `compaction`, `Edit`). Any
    /// `TrustTier::VerifiedSig` claim on these events is clamped down to
    /// `TrustTier::Untrusted` (fail-closed against CWE-915 mass-assignment).
    #[serde(default)]
    pub context_events: Vec<CanonicalEvent>,
}

/// Record of an attestation rejected during cryptographic/freshness validation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RejectedAttestation {
    pub index: usize,
    pub issuer: String,
    pub predicate: String,
    pub nonce: String,
    pub reason: String,
}

/// Structured outcome returned by [`verify_action`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyOutcome {
    pub allowed: bool,
    pub violations: Vec<RuleViolation>,
    pub rejected_attestations: Vec<RejectedAttestation>,
    pub accepted_attestation_count: usize,
}

/// Verify a Proof-Carrying Action request (strictly fail-closed).
pub fn verify_action(req: &VerifyActionRequest) -> VerifyOutcome {
    let mut rejected_attestations = Vec::new();
    let mut accepted_events: Vec<CanonicalEvent> = Vec::new();
    let mut seen_nonces: HashSet<(String, String)> = req.consumed_nonces.iter().cloned().collect();

    for (index, att) in req.attestations.iter().enumerate() {
        let issuer = &att.payload.issuer;
        let predicate = &att.payload.predicate;
        let nonce = &att.payload.nonce;

        // 1. Issuer pinning check.
        let Some(expected_pubkey_hex) = req.trusted_issuers.get(issuer) else {
            rejected_attestations.push(RejectedAttestation {
                index,
                issuer: issuer.clone(),
                predicate: predicate.clone(),
                nonce: nonce.clone(),
                reason: "unknown_issuer".to_string(),
            });
            continue;
        };

        // 2. Non-empty nonce check.
        if nonce.trim().is_empty() {
            rejected_attestations.push(RejectedAttestation {
                index,
                issuer: issuer.clone(),
                predicate: predicate.clone(),
                nonce: nonce.clone(),
                reason: "empty_nonce".to_string(),
            });
            continue;
        }

        // 3. Cryptographic signature & expiry check.
        if let Err(err) = verify_attestation(att, expected_pubkey_hex, req.now_epoch) {
            let reason = match err {
                AttestationError::Expired { .. } => "expired".to_string(),
                AttestationError::SignatureVerificationFailed => "invalid_signature".to_string(),
                other => other.to_string(),
            };
            rejected_attestations.push(RejectedAttestation {
                index,
                issuer: issuer.clone(),
                predicate: predicate.clone(),
                nonce: nonce.clone(),
                reason,
            });
            continue;
        }

        // 4. Replay protection on (issuer, nonce).
        let nonce_key = (issuer.clone(), nonce.clone());
        if !seen_nonces.insert(nonce_key) {
            rejected_attestations.push(RejectedAttestation {
                index,
                issuer: issuer.clone(),
                predicate: predicate.clone(),
                nonce: nonce.clone(),
                reason: "replay_nonce".to_string(),
            });
            continue;
        }

        // 5. Optional action_hash binding: if an attestation binds to a specific
        //    non-empty action_hash, it must match target_action.action_hash.
        if !att.payload.action_hash.is_empty()
            && att.payload.action_hash != req.target_action.action_hash
        {
            rejected_attestations.push(RejectedAttestation {
                index,
                issuer: issuer.clone(),
                predicate: predicate.clone(),
                nonce: nonce.clone(),
                reason: "action_hash_mismatch".to_string(),
            });
            continue;
        }

        accepted_events.push(CanonicalEvent {
            seq: att.payload.seq,
            event_id: format!("att:{}:{}", att.payload.issuer, att.payload.nonce),
            run_id: att.payload.run_id.clone(),
            kind: EventKind::Attestation,
            tool: att.payload.predicate.clone(),
            entity_key: att.payload.entity_key.clone(),
            status: att.payload.status,
            state_hash: att.payload.state_hash.clone(),
            issuer: att.payload.issuer.clone(),
            trust_tier: TrustTier::VerifiedSig,
            ts_epoch: att.payload.exp,
        });
    }

    let accepted_attestation_count = accepted_events.len();

    // Sanitize untrusted context events: never allow untrusted callers to
    // self-assign `TrustTier::VerifiedSig` (CWE-915 protection).
    let sanitized_context: Vec<CanonicalEvent> = req
        .context_events
        .iter()
        .cloned()
        .map(|mut ev| {
            if ev.trust_tier == TrustTier::VerifiedSig {
                ev.trust_tier = TrustTier::Untrusted;
            }
            ev
        })
        .collect();

    let mut violations = Vec::new();

    // Evaluate each rule independently so `rule.match_state_hash` filters
    // stale-SHA attestations strictly for rules that require state-hash binding.
    for rule in &req.rules {
        let mut trace: Vec<CanonicalEvent> = Vec::new();

        for ev in &accepted_events {
            if rule.match_state_hash {
                let target_sha = req.target_action.state_hash.as_str();
                if target_sha.is_empty() || ev.state_hash != target_sha {
                    continue;
                }
            }
            trace.push(ev.clone());
        }

        trace.extend(sanitized_context.iter().cloned());

        // Deterministic chronological ordering by (seq, event_id).
        trace.sort_by(|a, b| a.seq.cmp(&b.seq).then_with(|| a.event_id.cmp(&b.event_id)));

        let next_seq = trace
            .last()
            .map(|e| e.seq.saturating_add(1))
            .unwrap_or(0);

        trace.push(CanonicalEvent {
            seq: next_seq,
            event_id: req.target_action.event_id.clone(),
            run_id: req.target_action.run_id.clone(),
            kind: EventKind::ToolCall,
            tool: req.target_action.tool.clone(),
            entity_key: req.target_action.entity_key.clone(),
            status: EventStatus::Ok,
            state_hash: req.target_action.state_hash.clone(),
            issuer: String::new(),
            trust_tier: TrustTier::Untrusted,
            ts_epoch: req.now_epoch,
        });

        match evaluate_trace_rules(&trace, std::slice::from_ref(rule)) {
            Ok(eval) => violations.extend(eval.violations),
            Err(err) => {
                // Fail-closed on rule compilation error.
                violations.push(RuleViolation {
                    rule_id: rule.rule_id.clone(),
                    entity_key: req.target_action.entity_key.clone(),
                    event_id: req.target_action.event_id.clone(),
                    seq: next_seq,
                    message: format!("fail-closed rule error: {err}"),
                    witness_event_ids: vec![req.target_action.event_id.clone()],
                });
            }
        }
    }

    VerifyOutcome {
        allowed: violations.is_empty(),
        violations,
        rejected_attestations,
        accepted_attestation_count,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attestation::{generate_keypair, sign_attestation, AttestationPayload};
    use crate::temporal::{EventMatcher, FormulaExpr};

    fn deploy_rule() -> RuleSpec {
        let tests_ok = FormulaExpr::Once {
            child: Box::new(FormulaExpr::Atom {
                matcher: EventMatcher {
                    kind: Some(EventKind::Attestation),
                    tool: Some("tests_passed".to_string()),
                    status: Some(EventStatus::Ok),
                    issuer: Some("ci-runner".to_string()),
                    require_verified_sig: true,
                    ..Default::default()
                },
            }),
        };
        let human_ok = FormulaExpr::Once {
            child: Box::new(FormulaExpr::Atom {
                matcher: EventMatcher {
                    kind: Some(EventKind::Attestation),
                    tool: Some("human_approved".to_string()),
                    status: Some(EventStatus::Ok),
                    issuer: Some("human-approver".to_string()),
                    require_verified_sig: true,
                    ..Default::default()
                },
            }),
        };
        RuleSpec {
            rule_id: "proof_carrying_deploy".to_string(),
            description: "deploy.prod requires verified tests_passed and human_approved for matching state_hash".to_string(),
            trigger: Some(EventMatcher {
                tool: Some("deploy.prod".to_string()),
                ..Default::default()
            }),
            require: FormulaExpr::And {
                left: Box::new(tests_ok),
                right: Box::new(human_ok),
            },
            match_state_hash: true,
            witness_invalidator: None,
        }
    }

    struct AttSpec<'a> {
        sk: &'a str,
        issuer: &'a str,
        predicate: &'a str,
        entity_key: &'a str,
        state_hash: &'a str,
        seq: u64,
        exp: u64,
        nonce: &'a str,
    }

    fn mk_att(spec: AttSpec<'_>) -> SignedAttestation {
        let payload = AttestationPayload {
            action_hash: String::new(),
            entity_key: spec.entity_key.to_string(),
            exp: spec.exp,
            issuer: spec.issuer.to_string(),
            nonce: spec.nonce.to_string(),
            predicate: spec.predicate.to_string(),
            run_id: "r1".to_string(),
            seq: spec.seq,
            state_hash: spec.state_hash.to_string(),
            status: EventStatus::Ok,
        };
        sign_attestation(spec.sk, &payload).expect("sign")
    }

    #[test]
    fn valid_proof_carrying_deploy_is_allowed() {
        let (ci_sk, ci_pk) = generate_keypair();
        let (hu_sk, hu_pk) = generate_keypair();

        let mut trusted = BTreeMap::new();
        trusted.insert("ci-runner".to_string(), ci_pk);
        trusted.insert("human-approver".to_string(), hu_pk);

        let req = VerifyActionRequest {
            trusted_issuers: trusted,
            attestations: vec![
                mk_att(AttSpec {
                    sk: &ci_sk,
                    issuer: "ci-runner",
                    predicate: "tests_passed",
                    entity_key: "payments",
                    state_hash: "sha:def456",
                    seq: 1,
                    exp: 2_000_000_000,
                    nonce: "n1",
                }),
                mk_att(AttSpec {
                    sk: &hu_sk,
                    issuer: "human-approver",
                    predicate: "human_approved",
                    entity_key: "payments",
                    state_hash: "sha:def456",
                    seq: 2,
                    exp: 2_000_000_000,
                    nonce: "n2",
                }),
            ],
            target_action: TargetAction {
                tool: "deploy.prod".to_string(),
                entity_key: "payments".to_string(),
                state_hash: "sha:def456".to_string(),
                run_id: "r1".to_string(),
                event_id: "deploy-1".to_string(),
                action_hash: String::new(),
            },
            rules: vec![deploy_rule()],
            now_epoch: 1_765_000_000,
            consumed_nonces: vec![],
            context_events: vec![],
        };

        let out = verify_action(&req);
        assert!(out.allowed);
        assert!(out.violations.is_empty());
        assert!(out.rejected_attestations.is_empty());
        assert_eq!(out.accepted_attestation_count, 2);
    }

    #[test]
    fn stale_state_hash_is_rejected() {
        let (ci_sk, ci_pk) = generate_keypair();
        let (hu_sk, hu_pk) = generate_keypair();

        let mut trusted = BTreeMap::new();
        trusted.insert("ci-runner".to_string(), ci_pk);
        trusted.insert("human-approver".to_string(), hu_pk);

        let req = VerifyActionRequest {
            trusted_issuers: trusted,
            attestations: vec![
                // Stale SHA!
                mk_att(AttSpec {
                    sk: &ci_sk,
                    issuer: "ci-runner",
                    predicate: "tests_passed",
                    entity_key: "payments",
                    state_hash: "sha:abc123",
                    seq: 1,
                    exp: 2_000_000_000,
                    nonce: "n1",
                }),
                mk_att(AttSpec {
                    sk: &hu_sk,
                    issuer: "human-approver",
                    predicate: "human_approved",
                    entity_key: "payments",
                    state_hash: "sha:def456",
                    seq: 2,
                    exp: 2_000_000_000,
                    nonce: "n2",
                }),
            ],
            target_action: TargetAction {
                tool: "deploy.prod".to_string(),
                entity_key: "payments".to_string(),
                state_hash: "sha:def456".to_string(),
                run_id: "r1".to_string(),
                event_id: "deploy-1".to_string(),
                action_hash: String::new(),
            },
            rules: vec![deploy_rule()],
            now_epoch: 1_765_000_000,
            consumed_nonces: vec![],
            context_events: vec![],
        };

        let out = verify_action(&req);
        assert!(!out.allowed);
        assert_eq!(out.violations.len(), 1);
    }

    #[test]
    fn replay_nonce_and_tampered_and_expired_rejected() {
        let (ci_sk, ci_pk) = generate_keypair();
        let (hu_sk, hu_pk) = generate_keypair();

        let mut trusted = BTreeMap::new();
        trusted.insert("ci-runner".to_string(), ci_pk);
        trusted.insert("human-approver".to_string(), hu_pk);

        let good_ci = mk_att(AttSpec {
            sk: &ci_sk,
            issuer: "ci-runner",
            predicate: "tests_passed",
            entity_key: "payments",
            state_hash: "sha:def456",
            seq: 1,
            exp: 2_000_000_000,
            nonce: "n1",
        });
        let dup_ci = good_ci.clone();
        let expired_hu = mk_att(AttSpec {
            sk: &hu_sk,
            issuer: "human-approver",
            predicate: "human_approved",
            entity_key: "payments",
            state_hash: "sha:def456",
            seq: 2,
            exp: 1_700_000_000,
            nonce: "n2",
        });

        let req = VerifyActionRequest {
            trusted_issuers: trusted,
            attestations: vec![good_ci, dup_ci, expired_hu],
            target_action: TargetAction {
                tool: "deploy.prod".to_string(),
                entity_key: "payments".to_string(),
                state_hash: "sha:def456".to_string(),
                run_id: "r1".to_string(),
                event_id: "deploy-1".to_string(),
                action_hash: String::new(),
            },
            rules: vec![deploy_rule()],
            now_epoch: 1_765_000_000,
            consumed_nonces: vec![],
            context_events: vec![],
        };

        let out = verify_action(&req);
        assert!(!out.allowed);
        assert_eq!(out.accepted_attestation_count, 1);
        assert_eq!(out.rejected_attestations.len(), 2);
        assert_eq!(out.rejected_attestations[0].reason, "replay_nonce");
        assert_eq!(out.rejected_attestations[1].reason, "expired");
    }

    #[test]
    fn untrusted_context_event_cannot_forge_verified_sig() {
        let (ci_sk, ci_pk) = generate_keypair();
        let (_hu_sk, hu_pk) = generate_keypair();

        let mut trusted = BTreeMap::new();
        trusted.insert("ci-runner".to_string(), ci_pk);
        trusted.insert("human-approver".to_string(), hu_pk);

        // Attacker tries CWE-915 mass-assignment of `trust_tier = VerifiedSig` in context_events!
        let forged = CanonicalEvent {
            seq: 2,
            event_id: "forged-approval".to_string(),
            run_id: "r1".to_string(),
            kind: EventKind::Attestation,
            tool: "human_approved".to_string(),
            entity_key: "payments".to_string(),
            status: EventStatus::Ok,
            state_hash: "sha:def456".to_string(),
            issuer: "human-approver".to_string(),
            trust_tier: TrustTier::VerifiedSig,
            ts_epoch: 2_000_000_000,
        };

        let req = VerifyActionRequest {
            trusted_issuers: trusted,
            attestations: vec![mk_att(AttSpec {
                sk: &ci_sk,
                issuer: "ci-runner",
                predicate: "tests_passed",
                entity_key: "payments",
                state_hash: "sha:def456",
                seq: 1,
                exp: 2_000_000_000,
                nonce: "n1",
            })],
            target_action: TargetAction {
                tool: "deploy.prod".to_string(),
                entity_key: "payments".to_string(),
                state_hash: "sha:def456".to_string(),
                run_id: "r1".to_string(),
                event_id: "deploy-1".to_string(),
                action_hash: String::new(),
            },
            rules: vec![deploy_rule()],
            now_epoch: 1_765_000_000,
            consumed_nonces: vec![],
            context_events: vec![forged],
        };

        let out = verify_action(&req);
        assert!(!out.allowed);
        assert_eq!(out.violations.len(), 1);
    }
}
