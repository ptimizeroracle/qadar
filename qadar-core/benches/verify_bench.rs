//! Criterion benchmarks for `qadar-core` Proof-Carrying Action verification
//! (`verify_action` with 1, 10, 50 attestations) and Past-Time FO-LTL trace
//! evaluation (`evaluate_trace_rules` with 10, 100, 1000 events).

use std::collections::BTreeMap;

use criterion::{black_box, criterion_group, criterion_main, BenchmarkId, Criterion};

use qadar_core::attestation::{generate_keypair, sign_attestation, AttestationPayload};
use qadar_core::ir::{CanonicalEvent, EventKind, EventStatus, TrustTier};
use qadar_core::temporal::{evaluate_trace_rules, EventMatcher, FormulaExpr, RuleSpec};
use qadar_core::verify::{verify_action, TargetAction, VerifyActionRequest};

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
    let no_edit_since_tests = FormulaExpr::Since {
        left: Box::new(FormulaExpr::Not {
            child: Box::new(FormulaExpr::Atom {
                matcher: EventMatcher {
                    tool: Some("Edit".to_string()),
                    ..Default::default()
                },
            }),
        }),
        right: Box::new(FormulaExpr::Atom {
            matcher: EventMatcher {
                kind: Some(EventKind::Attestation),
                tool: Some("tests_passed".to_string()),
                status: Some(EventStatus::Ok),
                require_verified_sig: true,
                ..Default::default()
            },
        }),
    };
    RuleSpec {
        rule_id: "bench_deploy_rule".to_string(),
        description: "deploy requires verified tests_passed and no Edit since".to_string(),
        trigger: Some(EventMatcher {
            tool: Some("deploy.prod".to_string()),
            ..Default::default()
        }),
        require: FormulaExpr::And {
            left: Box::new(tests_ok),
            right: Box::new(no_edit_since_tests),
        },
        match_state_hash: true,
        match_action_hash: false,
        witness_invalidator: None,
    }
}

fn build_verify_request(num_attestations: usize) -> VerifyActionRequest {
    let (sk, pk) = generate_keypair();
    let mut trusted = BTreeMap::new();
    trusted.insert("ci-runner".to_string(), pk);

    let attestations = (0..num_attestations)
        .map(|i| {
            let payload = AttestationPayload {
                action_hash: String::new(),
                aud: String::new(),
                entity_key: "payments".to_string(),
                exp: 2_000_000_000,
                issuer: "ci-runner".to_string(),
                nonce: format!("nonce-{i}"),
                predicate: "tests_passed".to_string(),
                run_id: "bench-run".to_string(),
                seq: i as u64,
                state_hash: "sha256:benchdeadbeef".to_string(),
                status: EventStatus::Ok,
            };
            sign_attestation(&sk, &payload).expect("sign")
        })
        .collect();

    VerifyActionRequest {
        trusted_issuers: trusted,
        attestations,
        target_action: TargetAction {
            tool: "deploy.prod".to_string(),
            entity_key: "payments".to_string(),
            state_hash: "sha256:benchdeadbeef".to_string(),
            run_id: "bench-run".to_string(),
            event_id: "deploy-target".to_string(),
            action_hash: String::new(),
        },
        rules: vec![deploy_rule()],
        now_epoch: 1_765_000_000,
        consumed_nonces: vec![],
        context_events: vec![],
        webauthn_policy: None,
        expected_aud: String::new(),
        max_ttl_secs: None,
        revoked_kids: vec![],
        oidc_policies: BTreeMap::new(),
        jwks_snapshots: BTreeMap::new(),
    }
}

fn build_trace(num_events: usize) -> Vec<CanonicalEvent> {
    let mut events = Vec::with_capacity(num_events);
    for i in 0..num_events {
        let is_last = i + 1 == num_events;
        let is_test = i % 10 == 5 || i + 2 == num_events;
        let (kind, tool, trust_tier) = if is_last {
            (EventKind::ToolCall, "deploy.prod", TrustTier::Untrusted)
        } else if is_test {
            (
                EventKind::Attestation,
                "tests_passed",
                TrustTier::VerifiedSig,
            )
        } else {
            (EventKind::ToolCall, "Read", TrustTier::Untrusted)
        };
        events.push(CanonicalEvent {
            seq: i as u64,
            event_id: format!("ev-{i}"),
            run_id: "bench-run".to_string(),
            kind,
            tool: tool.to_string(),
            entity_key: format!("svc-{}", i % 4),
            status: EventStatus::Ok,
            state_hash: "sha256:bench".to_string(),
            issuer: if is_test {
                "ci-runner".to_string()
            } else {
                String::new()
            },
            trust_tier,
            ts_epoch: 1_765_000_000 + i as u64,
        });
    }
    events
}

fn bench_verify_action(c: &mut Criterion) {
    let mut group = c.benchmark_group("verify_action");
    for count in [1usize, 10, 50] {
        let req = build_verify_request(count);
        group.bench_with_input(BenchmarkId::from_parameter(count), &req, |b, req| {
            b.iter(|| {
                let out = verify_action(black_box(req));
                black_box(out.allowed)
            });
        });
    }
    group.finish();
}

fn bench_evaluate_trace_rules(c: &mut Criterion) {
    let mut group = c.benchmark_group("evaluate_trace_rules");
    let rules = vec![deploy_rule()];
    for count in [10usize, 100, 1000] {
        let trace = build_trace(count);
        group.bench_with_input(BenchmarkId::from_parameter(count), &trace, |b, trace| {
            b.iter(|| {
                let res = evaluate_trace_rules(black_box(trace), black_box(&rules)).expect("eval");
                black_box(res.passed)
            });
        });
    }
    group.finish();
}

criterion_group!(benches, bench_verify_action, bench_evaluate_trace_rules);
criterion_main!(benches);
