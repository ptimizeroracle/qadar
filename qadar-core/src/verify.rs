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

use crate::attestation::{verify_attestation_with_policy, AttestationError, SignedAttestation};
use crate::ir::{CanonicalEvent, EventKind, EventStatus, TrustTier};
use crate::temporal::{evaluate_trace_rules, RuleSpec, RuleViolation};
use crate::webauthn::WebAuthnPolicy;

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
    /// Optional W3C WebAuthn Level 3 (§7.2) Relying Party policy.
    /// Defaults to `None` for Ed25519 backward compatibility; any
    /// `alg == "webauthn-es256"` attestation fails closed when `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webauthn_policy: Option<WebAuthnPolicy>,
    /// Optional audience scope (PCAA v0.2). Every admitted attestation must
    /// satisfy `att.payload.aud == req.expected_aud` (fail-closed in both
    /// directions: scoped receivers reject unscoped proofs, and unscoped
    /// receivers reject proofs scoped to another audience).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub expected_aud: String,
    /// Optional maximum remaining TTL in seconds (`exp - now_epoch <= max_ttl_secs`).
    /// Prevents over-long attestations from bloating replay-store retention windows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_ttl_secs: Option<u64>,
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

/// Allocation-free rejection reason returned by [`evaluate_attestation_admission`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdmissionRejection {
    UnknownIssuer,
    EmptyNonce,
    InvalidSignature,
    AudienceMismatch,
    Expired,
    TtlExceeded,
    ReplayNonce,
    ActionHashMismatch,
    StateHashMismatch,
}

impl AdmissionRejection {
    /// Stable machine-readable rejection reason string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnknownIssuer => "unknown_issuer",
            Self::EmptyNonce => "empty_nonce",
            Self::InvalidSignature => "invalid_signature",
            Self::AudienceMismatch => "audience_mismatch",
            Self::Expired => "expired",
            Self::TtlExceeded => "ttl_exceeded",
            Self::ReplayNonce => "replay_nonce",
            Self::ActionHashMismatch => "action_hash_mismatch",
            Self::StateHashMismatch => "state_hash_mismatch",
        }
    }
}

/// Pure, allocation-free authorization-gate kernel for attestation admission.
///
/// Strictly fail-closed: returns `Ok(())` if and only if every precondition
/// holds simultaneously (trusted issuer, non-empty non-replayed nonce, valid
/// signature, matching audience, `exp > now_epoch`, remaining TTL within
/// `max_ttl_secs` when `max_ttl_active` is `true`, matching `action_hash`
/// whenever `action_hash_required` is `true`, and matching `state_hash`
/// whenever `state_hash_required` is `true`).
#[allow(clippy::too_many_arguments)]
pub const fn evaluate_attestation_admission(
    issuer_trusted: bool,
    sig_valid: bool,
    exp: u64,
    now_epoch: u64,
    max_ttl_active: bool,
    max_ttl_secs: u64,
    aud_matches: bool,
    nonce_present: bool,
    nonce_replayed: bool,
    action_hash_required: bool,
    action_hash_matches: bool,
    state_hash_required: bool,
    state_hash_matches: bool,
) -> Result<(), AdmissionRejection> {
    if !issuer_trusted {
        return Err(AdmissionRejection::UnknownIssuer);
    }
    if !nonce_present {
        return Err(AdmissionRejection::EmptyNonce);
    }
    if !sig_valid {
        return Err(AdmissionRejection::InvalidSignature);
    }
    if !aud_matches {
        return Err(AdmissionRejection::AudienceMismatch);
    }
    if exp <= now_epoch {
        return Err(AdmissionRejection::Expired);
    }
    if max_ttl_active && (exp - now_epoch) > max_ttl_secs {
        return Err(AdmissionRejection::TtlExceeded);
    }
    if nonce_replayed {
        return Err(AdmissionRejection::ReplayNonce);
    }
    if action_hash_required && !action_hash_matches {
        return Err(AdmissionRejection::ActionHashMismatch);
    }
    if state_hash_required && !state_hash_matches {
        return Err(AdmissionRejection::StateHashMismatch);
    }
    Ok(())
}

/// Pure, allocation-free CWE-915 trust-tier clamping kernel for untrusted
/// context events.
///
/// Any untrusted context event claiming `TrustTier::VerifiedSig` is clamped
/// down to `TrustTier::Untrusted`.
pub const fn clamp_context_trust_tier(claimed: TrustTier) -> TrustTier {
    match claimed {
        TrustTier::VerifiedSig => TrustTier::Untrusted,
        other => other,
    }
}

/// Verify a Proof-Carrying Action request (strictly fail-closed).
pub fn verify_action(req: &VerifyActionRequest) -> VerifyOutcome {
    let mut rejected_attestations = Vec::new();
    let mut accepted_events: Vec<(CanonicalEvent, String)> = Vec::new();
    let mut seen_nonces: HashSet<(String, String)> = req.consumed_nonces.iter().cloned().collect();
    let (max_ttl_active, max_ttl_secs) = match req.max_ttl_secs {
        Some(limit) => (true, limit),
        None => (false, 0),
    };

    for (index, att) in req.attestations.iter().enumerate() {
        let issuer = &att.payload.issuer;
        let predicate = &att.payload.predicate;
        let nonce = &att.payload.nonce;

        // Key rotation lookup: if `att.kid` is non-empty, require an exact
        // `<issuer>#<kid>` entry in `trusted_issuers` (never silently falling
        // back to `<issuer>`). Fall back to `<issuer>` ONLY when `att.kid` is empty.
        let lookup_key = if !att.kid.is_empty() {
            format!("{issuer}#{}", att.kid)
        } else {
            issuer.clone()
        };
        let expected_pubkey_hex = req.trusted_issuers.get(&lookup_key);
        let issuer_trusted = expected_pubkey_hex.is_some();
        let nonce_present = !nonce.trim().is_empty();

        // Cryptographic signature verification (only invoked when issuer is
        // pinned and nonce is non-empty; expiry is checked by the kernel gate).
        let (sig_valid, crypto_error_detail) = if let Some(pk) = expected_pubkey_hex {
            if nonce_present {
                match verify_attestation_with_policy(
                    att,
                    pk,
                    req.now_epoch,
                    req.webauthn_policy.as_ref(),
                ) {
                    Ok(()) | Err(AttestationError::Expired { .. }) => (true, None),
                    Err(AttestationError::SignatureVerificationFailed) => (false, None),
                    Err(other) => (false, Some(other.to_string())),
                }
            } else {
                (false, None)
            }
        } else {
            (false, None)
        };

        let nonce_key = (issuer.clone(), nonce.clone());
        let nonce_replayed = seen_nonces.contains(&nonce_key);
        let aud_matches = att.payload.aud == req.expected_aud;
        let action_hash_matches = att.payload.action_hash.is_empty()
            || att.payload.action_hash == req.target_action.action_hash;

        if let Err(rej) = evaluate_attestation_admission(
            issuer_trusted,
            sig_valid,
            att.payload.exp,
            req.now_epoch,
            max_ttl_active,
            max_ttl_secs,
            aud_matches,
            nonce_present,
            nonce_replayed,
            true,
            action_hash_matches,
            false,
            true,
        ) {
            let reason = match rej {
                AdmissionRejection::InvalidSignature => {
                    crypto_error_detail.unwrap_or_else(|| rej.as_str().to_string())
                }
                other => other.as_str().to_string(),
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

        seen_nonces.insert(nonce_key);

        accepted_events.push((
            CanonicalEvent {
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
            },
            att.payload.action_hash.clone(),
        ));
    }

    let accepted_attestation_count = accepted_events.len();

    // Sanitize untrusted context events: never allow untrusted callers to
    // self-assign `TrustTier::VerifiedSig` (CWE-915 protection).
    let sanitized_context: Vec<CanonicalEvent> = req
        .context_events
        .iter()
        .cloned()
        .map(|mut ev| {
            ev.trust_tier = clamp_context_trust_tier(ev.trust_tier);
            ev
        })
        .collect();

    let mut violations = Vec::new();

    // Evaluate each rule independently so `rule.match_state_hash` and
    // `rule.match_action_hash` filter stale-SHA or wildcard-action-hash
    // attestations strictly for rules that require those bindings.
    for rule in &req.rules {
        let mut trace: Vec<CanonicalEvent> = Vec::new();

        for (ev, ev_action_hash) in &accepted_events {
            let target_sha = req.target_action.state_hash.as_str();
            let state_hash_matches = !target_sha.is_empty() && ev.state_hash == target_sha;
            let target_action_hash = req.target_action.action_hash.as_str();
            let rule_action_hash_matches =
                !target_action_hash.is_empty() && ev_action_hash.as_str() == target_action_hash;
            if evaluate_attestation_admission(
                true,
                true,
                ev.ts_epoch,
                req.now_epoch,
                false,
                0,
                true,
                true,
                false,
                rule.match_action_hash,
                rule_action_hash_matches,
                rule.match_state_hash,
                state_hash_matches,
            )
            .is_err()
            {
                continue;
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
            match_action_hash: false,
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
            aud: String::new(),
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
            webauthn_policy: None,
            expected_aud: String::new(),
            max_ttl_secs: None,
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
            webauthn_policy: None,
            expected_aud: String::new(),
            max_ttl_secs: None,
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
            webauthn_policy: None,
            expected_aud: String::new(),
            max_ttl_secs: None,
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
            webauthn_policy: None,
            expected_aud: String::new(),
            max_ttl_secs: None,
        };

        let out = verify_action(&req);
        assert!(!out.allowed);
        assert_eq!(out.violations.len(), 1);
    }

    #[test]
    fn kid_key_rotation_and_no_silent_fallback() {
        let (ci_sk_v1, ci_pk_v1) = generate_keypair();
        let (ci_sk_v2, ci_pk_v2) = generate_keypair();
        let (hu_sk, hu_pk) = generate_keypair();

        let mut trusted = BTreeMap::new();
        trusted.insert("ci-runner".to_string(), ci_pk_v1);
        trusted.insert("ci-runner#2026-q4".to_string(), ci_pk_v2);
        trusted.insert("human-approver".to_string(), hu_pk);

        // 1. Valid rotated kid key succeeds.
        let mut rotated_ci = mk_att(AttSpec {
            sk: &ci_sk_v2,
            issuer: "ci-runner",
            predicate: "tests_passed",
            entity_key: "payments",
            state_hash: "sha:def456",
            seq: 1,
            exp: 2_000_000_000,
            nonce: "n1",
        });
        rotated_ci.kid = "2026-q4".to_string();

        let human = mk_att(AttSpec {
            sk: &hu_sk,
            issuer: "human-approver",
            predicate: "human_approved",
            entity_key: "payments",
            state_hash: "sha:def456",
            seq: 2,
            exp: 2_000_000_000,
            nonce: "n2",
        });

        let req_ok = VerifyActionRequest {
            trusted_issuers: trusted.clone(),
            attestations: vec![rotated_ci, human.clone()],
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
            webauthn_policy: None,
            expected_aud: String::new(),
            max_ttl_secs: None,
        };
        let out_ok = verify_action(&req_ok);
        assert!(out_ok.allowed);
        assert_eq!(out_ok.accepted_attestation_count, 2);

        // 2. Explicit unknown `kid` MUST NOT silently fall back to `ci-runner` v1 key!
        let mut unknown_kid_ci = mk_att(AttSpec {
            sk: &ci_sk_v1,
            issuer: "ci-runner",
            predicate: "tests_passed",
            entity_key: "payments",
            state_hash: "sha:def456",
            seq: 1,
            exp: 2_000_000_000,
            nonce: "n3",
        });
        unknown_kid_ci.kid = "revoked-2025".to_string();

        let req_bad = VerifyActionRequest {
            trusted_issuers: trusted,
            attestations: vec![unknown_kid_ci, human],
            target_action: TargetAction {
                tool: "deploy.prod".to_string(),
                entity_key: "payments".to_string(),
                state_hash: "sha:def456".to_string(),
                run_id: "r1".to_string(),
                event_id: "deploy-2".to_string(),
                action_hash: String::new(),
            },
            rules: vec![deploy_rule()],
            now_epoch: 1_765_000_000,
            consumed_nonces: vec![],
            context_events: vec![],
            webauthn_policy: None,
            expected_aud: String::new(),
            max_ttl_secs: None,
        };
        let out_bad = verify_action(&req_bad);
        assert!(!out_bad.allowed);
        assert_eq!(out_bad.rejected_attestations.len(), 1);
        assert_eq!(out_bad.rejected_attestations[0].reason, "unknown_issuer");
    }

    #[test]
    fn webauthn_es256_hardware_passkey_approval_end_to_end() {
        use crate::attestation::{canonical_payload_bytes, ALG_WEBAUTHN_ES256};
        use crate::webauthn::{
            p256_pubkey_sec1_hex_from_secret, payload_challenge_b64url, sign_webauthn_assertion,
            AUTH_DATA_FLAG_UP, AUTH_DATA_FLAG_UV,
        };

        let (ci_sk, ci_pk) = generate_keypair();
        let yubikey_sk = "3333333333333333333333333333333333333333333333333333333333333333";
        let yubikey_pk = p256_pubkey_sec1_hex_from_secret(yubikey_sk).expect("p256 pk");

        let mut trusted = BTreeMap::new();
        trusted.insert("ci-runner".to_string(), ci_pk);
        trusted.insert("human-approver#yubikey-1".to_string(), yubikey_pk);

        let human_payload = AttestationPayload {
            action_hash: String::new(),
            aud: String::new(),
            entity_key: "payments".to_string(),
            exp: 2_000_000_000,
            issuer: "human-approver".to_string(),
            nonce: "hw-n1".to_string(),
            predicate: "human_approved".to_string(),
            run_id: "r1".to_string(),
            seq: 2,
            state_hash: "sha:def456".to_string(),
            status: EventStatus::Ok,
        };
        let canonical = canonical_payload_bytes(&human_payload).expect("canonical");
        let challenge = payload_challenge_b64url(&canonical);
        let assertion = sign_webauthn_assertion(
            yubikey_sk,
            "qadar.local",
            "https://qadar.local",
            &challenge,
            AUTH_DATA_FLAG_UP | AUTH_DATA_FLAG_UV,
            7,
            true,
        )
        .expect("webauthn sign");

        let hw_att = SignedAttestation {
            payload: human_payload,
            signature_hex: String::new(),
            alg: ALG_WEBAUTHN_ES256.to_string(),
            kid: "yubikey-1".to_string(),
            webauthn: Some(assertion),
        };

        let policy = WebAuthnPolicy::new("qadar.local", vec!["https://qadar.local".to_string()]);

        // 0. Omitting webauthn_policy MUST fail closed on webauthn-es256 attestations!
        let req_missing_policy = VerifyActionRequest {
            trusted_issuers: trusted.clone(),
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
                hw_att.clone(),
            ],
            target_action: TargetAction {
                tool: "deploy.prod".to_string(),
                entity_key: "payments".to_string(),
                state_hash: "sha:def456".to_string(),
                run_id: "r1".to_string(),
                event_id: "deploy-hw-nopolicy".to_string(),
                action_hash: String::new(),
            },
            rules: vec![deploy_rule()],
            now_epoch: 1_765_000_000,
            consumed_nonces: vec![],
            context_events: vec![],
            webauthn_policy: None,
            expected_aud: String::new(),
            max_ttl_secs: None,
        };
        let out_missing = verify_action(&req_missing_policy);
        assert!(!out_missing.allowed);
        assert_eq!(out_missing.rejected_attestations.len(), 1);
        assert!(out_missing.rejected_attestations[0]
            .reason
            .contains("WebAuthnPolicy"));

        let req = VerifyActionRequest {
            trusted_issuers: trusted.clone(),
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
                hw_att.clone(),
            ],
            target_action: TargetAction {
                tool: "deploy.prod".to_string(),
                entity_key: "payments".to_string(),
                state_hash: "sha:def456".to_string(),
                run_id: "r1".to_string(),
                event_id: "deploy-hw".to_string(),
                action_hash: String::new(),
            },
            rules: vec![deploy_rule()],
            now_epoch: 1_765_000_000,
            consumed_nonces: vec![],
            context_events: vec![],
            webauthn_policy: Some(policy.clone()),
            expected_aud: String::new(),
            max_ttl_secs: None,
        };

        let out = verify_action(&req);
        assert!(out.allowed);
        assert_eq!(out.accepted_attestation_count, 2);

        // Tampering the payload invalidates the WebAuthn challenge binding -> denied!
        let mut tampered_hw = hw_att;
        tampered_hw.payload.entity_key = "billing".to_string();
        let req_tampered = VerifyActionRequest {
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
                tampered_hw,
            ],
            target_action: TargetAction {
                tool: "deploy.prod".to_string(),
                entity_key: "payments".to_string(),
                state_hash: "sha:def456".to_string(),
                run_id: "r1".to_string(),
                event_id: "deploy-hw-tampered".to_string(),
                action_hash: String::new(),
            },
            rules: vec![deploy_rule()],
            now_epoch: 1_765_000_000,
            consumed_nonces: vec![],
            context_events: vec![],
            webauthn_policy: Some(policy),
            expected_aud: String::new(),
            max_ttl_secs: None,
        };
        let out_tampered = verify_action(&req_tampered);
        assert!(!out_tampered.allowed);
        assert_eq!(out_tampered.rejected_attestations.len(), 1);
    }

    #[test]
    fn audience_binding_blocks_cross_environment_and_unscoped_replays() {
        let (ci_sk, ci_pk) = generate_keypair();
        let (hu_sk, hu_pk) = generate_keypair();
        let mut trusted = BTreeMap::new();
        trusted.insert("ci-runner".to_string(), ci_pk);
        trusted.insert("human-approver".to_string(), hu_pk);

        let mk_scoped = |sk: &str, issuer: &str, pred: &str, nonce: &str, aud: &str| {
            let payload = AttestationPayload {
                action_hash: String::new(),
                aud: aud.to_string(),
                entity_key: "payments".to_string(),
                exp: 2_000_000_000,
                issuer: issuer.to_string(),
                nonce: nonce.to_string(),
                predicate: pred.to_string(),
                run_id: "r1".to_string(),
                seq: 1,
                state_hash: "sha:def456".to_string(),
                status: EventStatus::Ok,
            };
            sign_attestation(sk, &payload).expect("sign")
        };

        let target = TargetAction {
            tool: "deploy.prod".to_string(),
            entity_key: "payments".to_string(),
            state_hash: "sha:def456".to_string(),
            run_id: "r1".to_string(),
            event_id: "deploy-aud".to_string(),
            action_hash: String::new(),
        };

        // 1. Matching audience ("https://deploy.prod") -> ALLOWED.
        let req_ok = VerifyActionRequest {
            trusted_issuers: trusted.clone(),
            attestations: vec![
                mk_scoped(&ci_sk, "ci-runner", "tests_passed", "n1", "https://deploy.prod"),
                mk_scoped(&hu_sk, "human-approver", "human_approved", "n2", "https://deploy.prod"),
            ],
            target_action: target.clone(),
            rules: vec![deploy_rule()],
            now_epoch: 1_765_000_000,
            consumed_nonces: vec![],
            context_events: vec![],
            webauthn_policy: None,
            expected_aud: "https://deploy.prod".to_string(),
            max_ttl_secs: None,
        };
        assert!(verify_action(&req_ok).allowed);

        // 2. Staging attestation replayed against prod receiver -> REJECTED (audience_mismatch).
        let req_staging_to_prod = VerifyActionRequest {
            attestations: vec![
                mk_scoped(&ci_sk, "ci-runner", "tests_passed", "n3", "https://deploy.staging"),
                mk_scoped(&hu_sk, "human-approver", "human_approved", "n4", "https://deploy.prod"),
            ],
            ..req_ok.clone()
        };
        let out_staging = verify_action(&req_staging_to_prod);
        assert!(!out_staging.allowed);
        assert_eq!(out_staging.rejected_attestations.len(), 1);
        assert_eq!(out_staging.rejected_attestations[0].reason, "audience_mismatch");

        // 3. Unscoped v0.1 attestation replayed against scoped receiver -> REJECTED.
        let req_unscoped_to_scoped = VerifyActionRequest {
            attestations: vec![
                mk_scoped(&ci_sk, "ci-runner", "tests_passed", "n5", ""),
                mk_scoped(&hu_sk, "human-approver", "human_approved", "n6", "https://deploy.prod"),
            ],
            ..req_ok.clone()
        };
        let out_unscoped = verify_action(&req_unscoped_to_scoped);
        assert!(!out_unscoped.allowed);
        assert_eq!(out_unscoped.rejected_attestations[0].reason, "audience_mismatch");

        // 4. Scoped attestation replayed against unscoped receiver -> REJECTED.
        let req_scoped_to_unscoped = VerifyActionRequest {
            expected_aud: String::new(),
            ..req_ok
        };
        let out_s2u = verify_action(&req_scoped_to_unscoped);
        assert!(!out_s2u.allowed);
        assert_eq!(out_s2u.rejected_attestations.len(), 2);
        assert_eq!(out_s2u.rejected_attestations[0].reason, "audience_mismatch");
    }

    #[test]
    fn match_action_hash_blocks_wildcard_and_parameter_swap() {
        let (hu_sk, hu_pk) = generate_keypair();
        let mut trusted = BTreeMap::new();
        trusted.insert("human-approver".to_string(), hu_pk);

        let refund_rule = RuleSpec {
            rule_id: "proof_carrying_refund".to_string(),
            description: "refund requires human_approved bound to exact action_hash".to_string(),
            trigger: Some(EventMatcher {
                tool: Some("billing.refund".to_string()),
                ..Default::default()
            }),
            require: FormulaExpr::Once {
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
            },
            match_state_hash: false,
            match_action_hash: true,
            witness_invalidator: None,
        };

        let mk_refund_att = |action_hash: &str, nonce: &str| {
            let payload = AttestationPayload {
                action_hash: action_hash.to_string(),
                aud: String::new(),
                entity_key: "ORD-99".to_string(),
                exp: 2_000_000_000,
                issuer: "human-approver".to_string(),
                nonce: nonce.to_string(),
                predicate: "human_approved".to_string(),
                run_id: "r1".to_string(),
                seq: 1,
                state_hash: String::new(),
                status: EventStatus::Ok,
            };
            sign_attestation(&hu_sk, &payload).expect("sign")
        };

        let base_req = |att: SignedAttestation, target_hash: &str| VerifyActionRequest {
            trusted_issuers: trusted.clone(),
            attestations: vec![att],
            target_action: TargetAction {
                tool: "billing.refund".to_string(),
                entity_key: "ORD-99".to_string(),
                state_hash: String::new(),
                run_id: "r1".to_string(),
                event_id: "refund-1".to_string(),
                action_hash: target_hash.to_string(),
            },
            rules: vec![refund_rule.clone()],
            now_epoch: 1_765_000_000,
            consumed_nonces: vec![],
            context_events: vec![],
            webauthn_policy: None,
            expected_aud: String::new(),
            max_ttl_secs: None,
        };

        // 1. Exact matching action_hash -> ALLOWED.
        assert!(verify_action(&base_req(mk_refund_att("sha256:5usd", "n1"), "sha256:5usd")).allowed);

        // 2. Wildcard empty action_hash -> BLOCKED by match_action_hash=true!
        let out_wild = verify_action(&base_req(mk_refund_att("", "n2"), "sha256:50000usd"));
        assert!(!out_wild.allowed);
        assert_eq!(out_wild.violations.len(), 1);

        // 3. Swapped parameter hash ($5 approved, $50,000 requested) -> REJECTED!
        let out_swap = verify_action(&base_req(mk_refund_att("sha256:5usd", "n3"), "sha256:50000usd"));
        assert!(!out_swap.allowed);
        assert_eq!(out_swap.rejected_attestations[0].reason, "action_hash_mismatch");

        // 4. Empty target action_hash -> fail-closed BLOCKED!
        let out_empty_target = verify_action(&base_req(mk_refund_att("", "n4"), ""));
        assert!(!out_empty_target.allowed);
    }

    #[test]
    fn max_ttl_secs_rejects_excessive_expiry_and_allows_boundary() {
        let (ci_sk, ci_pk) = generate_keypair();
        let (hu_sk, hu_pk) = generate_keypair();
        let mut trusted = BTreeMap::new();
        trusted.insert("ci-runner".to_string(), ci_pk);
        trusted.insert("human-approver".to_string(), hu_pk);

        let now = 1_765_000_000u64;
        let cap = 3600u64;

        let req_boundary = VerifyActionRequest {
            trusted_issuers: trusted.clone(),
            attestations: vec![
                mk_att(AttSpec {
                    sk: &ci_sk,
                    issuer: "ci-runner",
                    predicate: "tests_passed",
                    entity_key: "payments",
                    state_hash: "sha:def456",
                    seq: 1,
                    exp: now + cap,
                    nonce: "n1",
                }),
                mk_att(AttSpec {
                    sk: &hu_sk,
                    issuer: "human-approver",
                    predicate: "human_approved",
                    entity_key: "payments",
                    state_hash: "sha:def456",
                    seq: 2,
                    exp: now + cap,
                    nonce: "n2",
                }),
            ],
            target_action: TargetAction {
                tool: "deploy.prod".to_string(),
                entity_key: "payments".to_string(),
                state_hash: "sha:def456".to_string(),
                run_id: "r1".to_string(),
                event_id: "deploy-ttl-ok".to_string(),
                action_hash: String::new(),
            },
            rules: vec![deploy_rule()],
            now_epoch: now,
            consumed_nonces: vec![],
            context_events: vec![],
            webauthn_policy: None,
            expected_aud: String::new(),
            max_ttl_secs: Some(cap),
        };
        assert!(verify_action(&req_boundary).allowed);

        // One second over max_ttl_secs -> REJECTED with ttl_exceeded.
        let req_over = VerifyActionRequest {
            attestations: vec![
                mk_att(AttSpec {
                    sk: &ci_sk,
                    issuer: "ci-runner",
                    predicate: "tests_passed",
                    entity_key: "payments",
                    state_hash: "sha:def456",
                    seq: 1,
                    exp: now + cap + 1,
                    nonce: "n3",
                }),
                mk_att(AttSpec {
                    sk: &hu_sk,
                    issuer: "human-approver",
                    predicate: "human_approved",
                    entity_key: "payments",
                    state_hash: "sha:def456",
                    seq: 2,
                    exp: now + cap,
                    nonce: "n4",
                }),
            ],
            ..req_boundary
        };
        let out_over = verify_action(&req_over);
        assert!(!out_over.allowed);
        assert_eq!(out_over.rejected_attestations.len(), 1);
        assert_eq!(out_over.rejected_attestations[0].reason, "ttl_exceeded");
    }
}
