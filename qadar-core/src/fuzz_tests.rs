//! Adversarial fuzz `proptest` suite for `qadar-core`.
//!
//! Exercises 600+ adversarial random-byte, malformed-JSON, corrupt-hex,
//! corrupt-WebAuthn, corrupt-signature, and CWE-915 injection cases proving
//! `verify_attestation`, `verify_webauthn_assertion`, `verify_action`,
//! `evaluate_trace_rules`, and `verify_receipt` NEVER panic and ALWAYS fail
//! closed.

use std::collections::BTreeMap;

use proptest::prelude::*;

use crate::attestation::{
    canonical_payload_bytes, generate_keypair, sign_attestation, verify_attestation,
    AttestationPayload, SignedAttestation, ALG_WEBAUTHN_ES256,
};
use crate::ir::{CanonicalEvent, EventKind, EventStatus, TrustTier};
use crate::receipt::{
    sha256_hex, sign_receipt, verify_receipt, ExecutionReceiptPayload, SignedExecutionReceipt,
};
use crate::temporal::{
    evaluate_trace_rules, EventMatcher, FormulaDag, FormulaExpr, FormulaNode, KernelEvent,
    RuleSpec, StreamingMonitor,
};
use crate::verify::{verify_action, TargetAction, VerifyActionRequest};
use crate::webauthn::{
    p256_pubkey_sec1_hex_from_secret, payload_challenge_b64url, sign_webauthn_assertion,
    verify_webauthn_assertion, WebAuthnAssertion, WebAuthnPolicy, AUTH_DATA_FLAG_UP,
    AUTH_DATA_FLAG_UV,
};

const FUZZ_CASES: u32 = 100;
const TEST_P256_SK: &str = "4444444444444444444444444444444444444444444444444444444444444444";

fn deploy_verified_rule() -> RuleSpec {
    RuleSpec {
        rule_id: "fuzz_verified_deploy".to_string(),
        description: "deploy requires verified attestation".to_string(),
        trigger: Some(EventMatcher {
            tool: Some("deploy.prod".to_string()),
            ..Default::default()
        }),
        require: FormulaExpr::Once {
            child: Box::new(FormulaExpr::Atom {
                matcher: EventMatcher {
                    kind: Some(EventKind::Attestation),
                    tool: Some("tests_passed".to_string()),
                    status: Some(EventStatus::Ok),
                    require_verified_sig: true,
                    ..Default::default()
                },
            }),
        },
        match_state_hash: true,
        match_action_hash: false,
        witness_invalidator: None,
    }
}

fn arb_event_kind() -> impl Strategy<Value = EventKind> {
    prop_oneof![
        Just(EventKind::ToolCall),
        Just(EventKind::ToolResult),
        Just(EventKind::UserApproval),
        Just(EventKind::Compaction),
        Just(EventKind::Attestation),
        Just(EventKind::PolicyChange),
    ]
}

fn arb_event_status() -> impl Strategy<Value = EventStatus> {
    prop_oneof![
        Just(EventStatus::Ok),
        Just(EventStatus::Error),
        Just(EventStatus::Denied),
        Just(EventStatus::Unknown),
    ]
}

fn arb_trust_tier() -> impl Strategy<Value = TrustTier> {
    prop_oneof![
        Just(TrustTier::VerifiedSig),
        Just(TrustTier::User),
        Just(TrustTier::System),
        Just(TrustTier::Untrusted),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(FUZZ_CASES))]

    /// 100 adversarial cases: arbitrary bytes/strings/JSON fed into `verify_attestation`
    /// never panic and always fail closed.
    #[test]
    fn fuzz_verify_attestation_never_panics_and_fails_closed(
        raw_json in any::<String>(),
        sig_bytes in prop::collection::vec(any::<u8>(), 0..96),
        pk_bytes in prop::collection::vec(any::<u8>(), 0..96),
        alg in prop_oneof![
            Just(String::new()),
            Just("ed25519".to_string()),
            Just(ALG_WEBAUTHN_ES256.to_string()),
            Just("none".to_string()),
            any::<String>(),
        ],
        kid in any::<String>(),
        entity_key in any::<String>(),
        now_epoch in any::<u64>(),
        exp in any::<u64>(),
    ) {
        // Malformed JSON must never panic on deserialization + verification.
        if let Ok(parsed) = serde_json::from_str::<SignedAttestation>(&raw_json) {
            let _ = verify_attestation(&parsed, &hex::encode(&pk_bytes), now_epoch);
        }

        let att = SignedAttestation {
            payload: AttestationPayload {
                action_hash: String::new(),
                aud: String::new(),
                entity_key,
                exp,
                issuer: "untrusted-fuzz".to_string(),
                nonce: "fuzz-n1".to_string(),
                predicate: "tests_passed".to_string(),
                run_id: "r1".to_string(),
                seq: 1,
                state_hash: "sha:fuzz".to_string(),
                status: EventStatus::Ok,
            },
            signature_hex: hex::encode(&sig_bytes),
            alg,
            kid,
            webauthn: None,
            oidc_jwt: None,
        };
        let res = verify_attestation(&att, &hex::encode(&pk_bytes), now_epoch);
        prop_assert!(res.is_err());
    }

    /// 100 adversarial cases: arbitrary WebAuthn assertion bytes, corrupt DER,
    /// corrupt auth_data, and malformed clientDataJSON never panic and always fail closed.
    #[test]
    fn fuzz_verify_webauthn_assertion_never_panics_and_fails_closed(
        auth_data in prop::collection::vec(any::<u8>(), 0..80),
        sig_bytes in prop::collection::vec(any::<u8>(), 0..96),
        pk_bytes in prop::collection::vec(any::<u8>(), 0..80),
        client_data_raw in any::<String>(),
        challenge in "[a-zA-Z0-9_-]{0,48}",
        require_uv in any::<bool>(),
        use_valid_json_shape in any::<bool>(),
    ) {
        let client_data_json = if use_valid_json_shape {
            serde_json::json!({
                "type": "webauthn.get",
                "challenge": challenge,
                "origin": "https://fuzz.example"
            })
            .to_string()
        } else {
            client_data_raw
        };

        let assertion = WebAuthnAssertion {
            authenticator_data_hex: hex::encode(&auth_data),
            client_data_json,
            signature_hex: hex::encode(&sig_bytes),
        };
        let mut policy = WebAuthnPolicy::new(
            "fuzz.example",
            vec!["https://fuzz.example".to_string()],
        );
        policy.require_uv = require_uv;
        let res = verify_webauthn_assertion(
            &assertion,
            &hex::encode(&pk_bytes),
            &challenge,
            &policy,
        );
        prop_assert!(res.is_err());
    }

    /// 100 adversarial cases: malformed JSON, forged attestations (Ed25519 & WebAuthn),
    /// unknown `kid`s, and CWE-915 context events claiming `VerifiedSig` never panic
    /// and ALWAYS produce `allowed == false`.
    #[test]
    fn fuzz_verify_action_never_panics_and_fails_closed(
        raw_req_json in any::<String>(),
        bad_sig in prop::collection::vec(any::<u8>(), 0..80),
        kid in "[a-z0-9_-]{0,12}",
        use_webauthn in any::<bool>(),
        ctx_tier in arb_trust_tier(),
        now_epoch in 1_700_000_000u64..1_800_000_000u64,
    ) {
        if let Ok(req) = serde_json::from_str::<VerifyActionRequest>(&raw_req_json) {
            let _ = verify_action(&req);
        }

        let (_sk, pk) = generate_keypair();
        let mut trusted = BTreeMap::new();
        trusted.insert("ci-runner".to_string(), pk);

        let forged_att = SignedAttestation {
            payload: AttestationPayload {
                action_hash: String::new(),
                aud: String::new(),
                entity_key: "payments".to_string(),
                exp: now_epoch.saturating_add(3600),
                issuer: "ci-runner".to_string(),
                nonce: "n-fuzz".to_string(),
                predicate: "tests_passed".to_string(),
                run_id: "r1".to_string(),
                seq: 1,
                state_hash: "sha:target".to_string(),
                status: EventStatus::Ok,
            },
            signature_hex: hex::encode(&bad_sig),
            alg: if use_webauthn {
                ALG_WEBAUTHN_ES256.to_string()
            } else {
                String::new()
            },
            kid,
            webauthn: if use_webauthn {
                Some(WebAuthnAssertion {
                    authenticator_data_hex: hex::encode(&bad_sig),
                    client_data_json: "{\"type\":\"webauthn.get\",\"challenge\":\"x\"}".to_string(),
                    signature_hex: hex::encode(&bad_sig),
                })
            } else {
                None
            },
            oidc_jwt: None,
        };

        let forged_ctx = CanonicalEvent {
            seq: 2,
            event_id: "ctx-forged".to_string(),
            run_id: "r1".to_string(),
            kind: EventKind::Attestation,
            tool: "tests_passed".to_string(),
            entity_key: "payments".to_string(),
            status: EventStatus::Ok,
            state_hash: "sha:target".to_string(),
            issuer: "ci-runner".to_string(),
            trust_tier: ctx_tier,
            ts_epoch: now_epoch.saturating_add(3600),
        };

        let req = VerifyActionRequest {
            trusted_issuers: trusted,
            attestations: vec![forged_att],
            target_action: TargetAction {
                tool: "deploy.prod".to_string(),
                entity_key: "payments".to_string(),
                state_hash: "sha:target".to_string(),
                run_id: "r1".to_string(),
                event_id: "deploy-fuzz".to_string(),
                action_hash: String::new(),
            },
            rules: vec![deploy_verified_rule()],
            now_epoch,
            consumed_nonces: vec![],
            context_events: vec![forged_ctx],
            webauthn_policy: None,
            expected_aud: String::new(),
            max_ttl_secs: None,
            revoked_kids: vec![],
            oidc_policies: BTreeMap::new(),
            jwks_snapshots: BTreeMap::new(),
        };

        let out = verify_action(&req);
        prop_assert!(!out.allowed);
        prop_assert_eq!(out.accepted_attestation_count, 0);
    }

    /// 100 adversarial cases: arbitrary traces fed to `evaluate_trace_rules` never
    /// panic and remain 100% deterministic across repeated evaluations.
    #[test]
    fn fuzz_evaluate_trace_rules_never_panics_and_is_deterministic(
        events_spec in prop::collection::vec(
            (
                arb_event_kind(),
                prop_oneof![
                    Just("tests_passed".to_string()),
                    Just("Edit".to_string()),
                    Just("deploy.prod".to_string()),
                    Just("Bash".to_string()),
                ],
                prop_oneof![
                    Just("payments".to_string()),
                    Just("billing".to_string()),
                    Just("auth".to_string()),
                ],
                arb_event_status(),
                arb_trust_tier(),
            ),
            0..40,
        ),
    ) {
        let trace: Vec<CanonicalEvent> = events_spec
            .into_iter()
            .enumerate()
            .map(|(i, (kind, tool, entity_key, status, trust_tier))| CanonicalEvent {
                seq: i as u64,
                event_id: format!("e-{i}"),
                run_id: "r-fuzz".to_string(),
                kind,
                tool,
                entity_key,
                status,
                state_hash: String::new(),
                issuer: "ci-runner".to_string(),
                trust_tier,
                ts_epoch: 1_765_000_000 + i as u64,
            })
            .collect();

        let rules = vec![deploy_verified_rule()];
        let r1 = evaluate_trace_rules(&trace, &rules).expect("eval 1");
        let r2 = evaluate_trace_rules(&trace, &rules).expect("eval 2");
        prop_assert_eq!(r1, r2);
    }

    /// 100 adversarial cases: arbitrary receipt JSON / signatures / keys fed into
    /// `verify_receipt` never panic and always fail closed.
    #[test]
    fn fuzz_verify_receipt_never_panics_and_fails_closed(
        raw_json in any::<String>(),
        sig_bytes in prop::collection::vec(any::<u8>(), 0..96),
        pk_bytes in prop::collection::vec(any::<u8>(), 0..96),
        allowed in any::<bool>(),
        executed_at in any::<u64>(),
        tool in any::<String>(),
    ) {
        if let Ok(parsed) = serde_json::from_str::<SignedExecutionReceipt>(&raw_json) {
            let _ = verify_receipt(&parsed, &hex::encode(&pk_bytes));
        }

        let receipt = SignedExecutionReceipt {
            payload: ExecutionReceiptPayload {
                action_hash: sha256_hex(tool.as_bytes()),
                allowed,
                entity_key: "payments".to_string(),
                executed_at,
                proof_bundle_hash: sha256_hex(b"bundle"),
                receipt_nonce: "rcpt-fuzz".to_string(),
                receiver_id: "receiver-1".to_string(),
                state_hash: "sha:1".to_string(),
                tool,
                verdict_hash: sha256_hex(b"verdict"),
            },
            signature_hex: hex::encode(&sig_bytes),
        };
        prop_assert!(verify_receipt(&receipt, &hex::encode(&pk_bytes)).is_err());
    }

    /// 100 adversarial cases: single-bit flips in valid Ed25519 attestations,
    /// valid WebAuthn P-256 assertions, and valid execution receipts ALWAYS fail closed.
    #[test]
    fn fuzz_single_bit_flip_always_invalidates_valid_signatures(
        byte_idx in 0usize..64,
        bit_mask in 1u8..=255u8,
    ) {
        // 1. Ed25519 attestation bit flip.
        let (sk, pk) = generate_keypair();
        let payload = AttestationPayload {
            action_hash: String::new(),
            aud: String::new(),
            entity_key: "payments".to_string(),
            exp: 2_000_000_000,
            issuer: "ci-runner".to_string(),
            nonce: "n1".to_string(),
            predicate: "tests_passed".to_string(),
            run_id: "r1".to_string(),
            seq: 1,
            state_hash: "sha:abc".to_string(),
            status: EventStatus::Ok,
        };
        let mut att = sign_attestation(&sk, &payload).expect("sign att");
        let mut sig_raw = hex::decode(&att.signature_hex).unwrap();
        let idx = byte_idx % sig_raw.len();
        sig_raw[idx] ^= bit_mask;
        att.signature_hex = hex::encode(sig_raw);
        prop_assert!(verify_attestation(&att, &pk, 1_765_000_000).is_err());

        // 2. WebAuthn P-256 assertion bit flip.
        let p256_pk = p256_pubkey_sec1_hex_from_secret(TEST_P256_SK).expect("p256 pk");
        let challenge = payload_challenge_b64url(&canonical_payload_bytes(&payload).unwrap());
        let mut wa = sign_webauthn_assertion(
            TEST_P256_SK,
            "qadar.local",
            "https://qadar.local",
            &challenge,
            AUTH_DATA_FLAG_UP | AUTH_DATA_FLAG_UV,
            1,
            false,
        )
        .expect("sign wa");
        let mut wa_sig = hex::decode(&wa.signature_hex).unwrap();
        let idx = byte_idx % wa_sig.len();
        wa_sig[idx] ^= bit_mask;
        wa.signature_hex = hex::encode(wa_sig);
        let wa_policy = WebAuthnPolicy::new(
            "qadar.local",
            vec!["https://qadar.local".to_string()],
        );
        prop_assert!(verify_webauthn_assertion(&wa, &p256_pk, &challenge, &wa_policy).is_err());

        // 3. Bilateral execution receipt bit flip.
        let r_payload = ExecutionReceiptPayload {
            action_hash: sha256_hex(b"act"),
            allowed: true,
            entity_key: "payments".to_string(),
            executed_at: 1_765_000_000,
            proof_bundle_hash: sha256_hex(b"bundle"),
            receipt_nonce: "rn1".to_string(),
            receiver_id: "srv-1".to_string(),
            state_hash: "sha:abc".to_string(),
            tool: "deploy.prod".to_string(),
            verdict_hash: sha256_hex(b"v"),
        };
        let mut rcpt = sign_receipt(&sk, &r_payload).expect("sign rcpt");
        let mut rcpt_sig = hex::decode(&rcpt.signature_hex).unwrap();
        let idx = byte_idx % rcpt_sig.len();
        rcpt_sig[idx] ^= bit_mask;
        rcpt.signature_hex = hex::encode(rcpt_sig);
        prop_assert!(verify_receipt(&rcpt, &pk).is_err());
    }
}

#[test]
fn inductive_state_constructor_matches_transition_laws() {
    let mut dag = FormulaDag::<6>::new();
    let a0 = dag.push(FormulaNode::Atom(0)).unwrap();
    let a1 = dag.push(FormulaNode::Atom(1)).unwrap();
    let y0 = dag.push(FormulaNode::Yesterday(a0)).unwrap();
    let o0 = dag.push(FormulaNode::Once(a0)).unwrap();
    let h1 = dag.push(FormulaNode::Historically(a1)).unwrap();
    let _s = dag.push(FormulaNode::Since(a1, y0)).unwrap();

    let prev = [true, false, false, true, true, false];
    let mut mon = StreamingMonitor::<2, 6>::from_single_entity_state(7, true, prev);
    let _ = mon.step(
        &dag,
        KernelEvent {
            entity_id: 7,
            pred_mask: 0b10,
        },
    );
    let (has_prev, curr) = mon.entity_state(7).unwrap();
    assert!(has_prev);
    assert!(!curr[a0]);
    assert!(curr[a1]);
    assert!(curr[y0]);
    assert!(curr[o0]);
    assert!(curr[h1]);
}
