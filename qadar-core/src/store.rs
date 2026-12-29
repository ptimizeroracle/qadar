//! Atomic replay-protection nonce store and verify-and-claim flow.
//!
//! [`verify_action`] is a pure function: it rejects `(issuer, nonce)` pairs
//! that the caller already lists in `consumed_nonces`, but it cannot see a
//! claim that another thread, process, or pod makes at the same time. This
//! module closes that gap with a shared [`NonceStore`] whose
//! [`NonceStore::claim_batch`] is atomic and all-or-nothing, and with
//! [`verify_and_claim_action`], which runs the full verification first and
//! then claims every admitted attestation nonce in one batch.
//!
//! Every store error and every conflict is a denial (fail closed): N callers
//! that present the same valid bundle to one shared store get exactly one
//! allowed outcome.

use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, MutexGuard};

use thiserror::Error;

use crate::temporal::RuleViolation;
use crate::verify::{verify_action, RejectedAttestation, VerifyActionRequest, VerifyOutcome};

/// Stable rule id added to a denied outcome when the store reports a replay.
pub const RULE_ID_REPLAY_PROTECTION: &str = "replay_protection";
/// Stable rule id added to a denied outcome when the store fails.
pub const RULE_ID_NONCE_STORE_ERROR: &str = "nonce_store_error";
/// Rejection reason recorded for the attestation that lost a replay race.
pub const REASON_REPLAY_NONCE: &str = "replay_nonce";

/// Error returned by a [`NonceStore`]. Callers must treat every error as a denial.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum NonceStoreError {
    /// Rejected input: empty issuer or nonce, or `exp_epoch <= now_epoch`.
    #[error("nonce store validation error: {0}")]
    Validation(String),
    /// Backend failure (for example a poisoned lock or a lost connection).
    #[error("nonce store storage error: {0}")]
    Storage(String),
}

/// Result of an atomic [`NonceStore::claim_batch`] call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BatchClaimOutcome {
    /// Every entry of the batch was claimed.
    Claimed,
    /// The first conflicting `(issuer, nonce)` in batch order. Zero entries
    /// of the batch were claimed.
    Conflict(String, String),
}

/// Thread-safe, atomic replay-protection store keyed by `(issuer, nonce)`.
///
/// An entry is active while `exp_epoch > now_epoch`. An expired entry does
/// not block a new claim of the same pair.
pub trait NonceStore: Send + Sync {
    /// Atomically claim `(issuer, nonce)` until `exp_epoch`.
    ///
    /// Returns `Ok(true)` on the first claim, `Ok(false)` when the pair is
    /// already active, and `Err` on invalid input or a storage failure.
    fn claim(
        &self,
        issuer: &str,
        nonce: &str,
        exp_epoch: u64,
        now_epoch: u64,
    ) -> Result<bool, NonceStoreError>;

    /// Atomically claim every `(issuer, nonce, exp_epoch)` entry, or none.
    ///
    /// A pair that is already active, or that occurs two times in `entries`,
    /// is a conflict. On a conflict or an error the store holds zero entries
    /// of this batch. An empty batch is [`BatchClaimOutcome::Claimed`].
    fn claim_batch(
        &self,
        entries: &[(String, String, u64)],
        now_epoch: u64,
    ) -> Result<BatchClaimOutcome, NonceStoreError>;

    /// Return `Ok(true)` when `(issuer, nonce)` is claimed and still active.
    fn contains(&self, issuer: &str, nonce: &str, now_epoch: u64) -> Result<bool, NonceStoreError>;

    /// Delete every expired entry (`exp_epoch <= now_epoch`) and return the count.
    fn prune(&self, now_epoch: u64) -> Result<usize, NonceStoreError>;
}

fn validate_pair(issuer: &str, nonce: &str) -> Result<(), NonceStoreError> {
    if issuer.is_empty() {
        return Err(NonceStoreError::Validation(
            "issuer must be a non-empty string".to_string(),
        ));
    }
    if nonce.is_empty() {
        return Err(NonceStoreError::Validation(
            "nonce must be a non-empty string".to_string(),
        ));
    }
    Ok(())
}

fn validate_claim(
    issuer: &str,
    nonce: &str,
    exp_epoch: u64,
    now_epoch: u64,
) -> Result<(), NonceStoreError> {
    validate_pair(issuer, nonce)?;
    if exp_epoch <= now_epoch {
        return Err(NonceStoreError::Validation(format!(
            "exp_epoch {exp_epoch} must be greater than now_epoch {now_epoch}"
        )));
    }
    Ok(())
}

type NonceMap = HashMap<(String, String), u64>;

/// In-process [`NonceStore`] backed by a [`std::sync::Mutex`].
///
/// A poisoned mutex is never recovered: every method then returns
/// [`NonceStoreError::Storage`].
#[derive(Debug, Default)]
pub struct InMemoryNonceStore(Mutex<NonceMap>);

impl InMemoryNonceStore {
    /// Create an empty store.
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> Result<MutexGuard<'_, NonceMap>, NonceStoreError> {
        self.0
            .lock()
            .map_err(|_| NonceStoreError::Storage("nonce store mutex is poisoned".to_string()))
    }
}

fn is_active(map: &NonceMap, key: &(String, String), now_epoch: u64) -> bool {
    map.get(key).is_some_and(|&exp| exp > now_epoch)
}

impl NonceStore for InMemoryNonceStore {
    fn claim(
        &self,
        issuer: &str,
        nonce: &str,
        exp_epoch: u64,
        now_epoch: u64,
    ) -> Result<bool, NonceStoreError> {
        validate_claim(issuer, nonce, exp_epoch, now_epoch)?;
        let mut map = self.lock()?;
        let key = (issuer.to_string(), nonce.to_string());
        if is_active(&map, &key, now_epoch) {
            return Ok(false);
        }
        // Either absent or expired: an expired entry is replaced.
        map.insert(key, exp_epoch);
        Ok(true)
    }

    fn claim_batch(
        &self,
        entries: &[(String, String, u64)],
        now_epoch: u64,
    ) -> Result<BatchClaimOutcome, NonceStoreError> {
        for (issuer, nonce, exp_epoch) in entries {
            validate_claim(issuer, nonce, *exp_epoch, now_epoch)?;
        }
        let mut map = self.lock()?;
        // Phase 1: check every entry before writing any of them.
        let mut seen: HashSet<(&str, &str)> = HashSet::with_capacity(entries.len());
        for (issuer, nonce, _exp_epoch) in entries {
            let duplicate = !seen.insert((issuer.as_str(), nonce.as_str()));
            if duplicate || is_active(&map, &(issuer.clone(), nonce.clone()), now_epoch) {
                return Ok(BatchClaimOutcome::Conflict(issuer.clone(), nonce.clone()));
            }
        }
        // Phase 2: commit the whole batch under the same lock.
        for (issuer, nonce, exp_epoch) in entries {
            map.insert((issuer.clone(), nonce.clone()), *exp_epoch);
        }
        Ok(BatchClaimOutcome::Claimed)
    }

    fn contains(&self, issuer: &str, nonce: &str, now_epoch: u64) -> Result<bool, NonceStoreError> {
        validate_pair(issuer, nonce)?;
        let map = self.lock()?;
        Ok(is_active(
            &map,
            &(issuer.to_string(), nonce.to_string()),
            now_epoch,
        ))
    }

    fn prune(&self, now_epoch: u64) -> Result<usize, NonceStoreError> {
        let mut map = self.lock()?;
        let before = map.len();
        map.retain(|_, exp| *exp > now_epoch);
        Ok(before - map.len())
    }
}

struct AdmittedEntry {
    index: usize,
    issuer: String,
    predicate: String,
    nonce: String,
}

/// Verify `req` with [`verify_action`] and atomically claim all admitted
/// attestation nonces in `store`.
///
/// - A request denied by [`verify_action`] is returned unchanged and makes
///   zero store calls.
/// - An allowed request with zero admitted attestations makes zero store calls.
/// - Otherwise one [`NonceStore::claim_batch`] call claims every admitted
///   `(issuer, nonce, exp)` at `req.now_epoch`. A conflict denies the action
///   with reason `replay_nonce` and rule id `replay_protection`; a store
///   error denies it with rule id `nonce_store_error`.
pub fn verify_and_claim_action(req: &VerifyActionRequest, store: &dyn NonceStore) -> VerifyOutcome {
    let mut outcome = verify_action(req);
    if !outcome.allowed {
        return outcome;
    }

    let rejected: HashSet<usize> = outcome
        .rejected_attestations
        .iter()
        .map(|r| r.index)
        .collect();
    let admitted: Vec<AdmittedEntry> = req
        .attestations
        .iter()
        .enumerate()
        .filter(|(index, _)| !rejected.contains(index))
        .map(|(index, att)| AdmittedEntry {
            index,
            issuer: att.payload.issuer.clone(),
            predicate: att.payload.predicate.clone(),
            nonce: att.payload.nonce.clone(),
        })
        .collect();
    if admitted.is_empty() {
        return outcome;
    }

    let entries: Vec<(String, String, u64)> = admitted
        .iter()
        .map(|entry| {
            let exp = req.attestations[entry.index].payload.exp;
            (entry.issuer.clone(), entry.nonce.clone(), exp)
        })
        .collect();

    match store.claim_batch(&entries, req.now_epoch) {
        Ok(BatchClaimOutcome::Claimed) => outcome,
        Ok(BatchClaimOutcome::Conflict(issuer, nonce)) => {
            let matched = admitted
                .iter()
                .find(|entry| entry.issuer == issuer && entry.nonce == nonce)
                .unwrap_or(&admitted[0]);
            outcome.allowed = false;
            outcome.accepted_attestation_count =
                outcome.accepted_attestation_count.saturating_sub(1);
            outcome.rejected_attestations.push(RejectedAttestation {
                index: matched.index,
                issuer: issuer.clone(),
                predicate: matched.predicate.clone(),
                nonce: nonce.clone(),
                reason: REASON_REPLAY_NONCE.to_string(),
            });
            outcome.violations.push(RuleViolation {
                rule_id: RULE_ID_REPLAY_PROTECTION.to_string(),
                entity_key: req.target_action.entity_key.clone(),
                event_id: req.target_action.event_id.clone(),
                seq: 0,
                message: format!(
                    "replay detected while claiming nonce ({issuer}, {nonce}); \
                     action rejected fail-closed"
                ),
                witness_event_ids: vec![format!("att:{issuer}:{nonce}")],
            });
            outcome
        }
        Err(err) => {
            outcome.allowed = false;
            outcome.violations.push(RuleViolation {
                rule_id: RULE_ID_NONCE_STORE_ERROR.to_string(),
                entity_key: req.target_action.entity_key.clone(),
                event_id: req.target_action.event_id.clone(),
                seq: 0,
                message: format!("nonce store failure; action rejected fail-closed: {err}"),
                witness_event_ids: Vec::new(),
            });
            outcome
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Barrier};

    use super::*;
    use crate::attestation::{
        generate_keypair, sign_attestation, AttestationPayload, SignedAttestation,
    };
    use crate::ir::{EventKind, EventStatus};
    use crate::temporal::{EventMatcher, FormulaExpr, RuleSpec};
    use crate::verify::TargetAction;

    const NOW: u64 = 1_765_000_000;
    const EXP: u64 = 2_000_000_000;

    fn entry(issuer: &str, nonce: &str, exp: u64) -> (String, String, u64) {
        (issuer.to_string(), nonce.to_string(), exp)
    }

    fn once_attested(predicate: &str, issuer: &str) -> FormulaExpr {
        FormulaExpr::Once {
            child: Box::new(FormulaExpr::Atom {
                matcher: EventMatcher {
                    kind: Some(EventKind::Attestation),
                    tool: Some(predicate.to_string()),
                    status: Some(EventStatus::Ok),
                    issuer: Some(issuer.to_string()),
                    require_verified_sig: true,
                    ..Default::default()
                },
            }),
        }
    }

    fn deploy_rule() -> RuleSpec {
        RuleSpec {
            rule_id: "proof_carrying_deploy".to_string(),
            description: "deploy.prod requires tests_passed and human_approved".to_string(),
            trigger: Some(EventMatcher {
                tool: Some("deploy.prod".to_string()),
                ..Default::default()
            }),
            require: FormulaExpr::And {
                left: Box::new(once_attested("tests_passed", "ci-runner")),
                right: Box::new(once_attested("human_approved", "human-approver")),
            },
            match_state_hash: true,
            match_action_hash: false,
            witness_invalidator: None,
        }
    }

    fn mk_att(sk: &str, issuer: &str, predicate: &str, seq: u64, nonce: &str) -> SignedAttestation {
        let payload = AttestationPayload {
            action_hash: String::new(),
            aud: String::new(),
            entity_key: "payments".to_string(),
            exp: EXP,
            issuer: issuer.to_string(),
            nonce: nonce.to_string(),
            predicate: predicate.to_string(),
            run_id: "r1".to_string(),
            seq,
            state_hash: "sha:def456".to_string(),
            status: EventStatus::Ok,
        };
        sign_attestation(sk, &payload).expect("sign")
    }

    struct Fixture {
        ci_sk: String,
        hu_sk: String,
        trusted: BTreeMap<String, String>,
    }

    impl Fixture {
        fn new() -> Self {
            let (ci_sk, ci_pk) = generate_keypair();
            let (hu_sk, hu_pk) = generate_keypair();
            let mut trusted = BTreeMap::new();
            trusted.insert("ci-runner".to_string(), ci_pk);
            trusted.insert("human-approver".to_string(), hu_pk);
            Self {
                ci_sk,
                hu_sk,
                trusted,
            }
        }

        fn ci(&self, nonce: &str) -> SignedAttestation {
            mk_att(&self.ci_sk, "ci-runner", "tests_passed", 1, nonce)
        }

        fn human(&self, nonce: &str) -> SignedAttestation {
            mk_att(&self.hu_sk, "human-approver", "human_approved", 2, nonce)
        }

        fn request(&self, attestations: Vec<SignedAttestation>) -> VerifyActionRequest {
            VerifyActionRequest {
                trusted_issuers: self.trusted.clone(),
                attestations,
                target_action: TargetAction {
                    tool: "deploy.prod".to_string(),
                    entity_key: "payments".to_string(),
                    state_hash: "sha:def456".to_string(),
                    run_id: "r1".to_string(),
                    event_id: "deploy-1".to_string(),
                    action_hash: String::new(),
                },
                rules: vec![deploy_rule()],
                now_epoch: NOW,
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

        fn valid_request(&self, ci_nonce: &str, hu_nonce: &str) -> VerifyActionRequest {
            self.request(vec![self.ci(ci_nonce), self.human(hu_nonce)])
        }
    }

    /// Delegating store that counts calls and can be told to fail or conflict.
    #[derive(Default)]
    struct ScriptedStore {
        inner: InMemoryNonceStore,
        calls: AtomicUsize,
        fail: bool,
        force_conflict: Option<(String, String)>,
    }

    impl ScriptedStore {
        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    impl NonceStore for ScriptedStore {
        fn claim(&self, i: &str, n: &str, e: u64, now: u64) -> Result<bool, NonceStoreError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.fail {
                return Err(NonceStoreError::Storage("backend offline".to_string()));
            }
            self.inner.claim(i, n, e, now)
        }

        fn claim_batch(
            &self,
            entries: &[(String, String, u64)],
            now: u64,
        ) -> Result<BatchClaimOutcome, NonceStoreError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.fail {
                return Err(NonceStoreError::Storage("backend offline".to_string()));
            }
            if let Some((i, n)) = &self.force_conflict {
                return Ok(BatchClaimOutcome::Conflict(i.clone(), n.clone()));
            }
            self.inner.claim_batch(entries, now)
        }

        fn contains(&self, i: &str, n: &str, now: u64) -> Result<bool, NonceStoreError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.inner.contains(i, n, now)
        }

        fn prune(&self, now: u64) -> Result<usize, NonceStoreError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.inner.prune(now)
        }
    }

    fn poisoned_store() -> Arc<InMemoryNonceStore> {
        let store = Arc::new(InMemoryNonceStore::new());
        let clone = Arc::clone(&store);
        let joined = std::thread::spawn(move || {
            let guard = clone.0.lock().expect("lock before poisoning");
            if guard.is_empty() {
                panic!("intentional panic to poison the nonce store mutex");
            }
            drop(guard);
        })
        .join();
        assert!(joined.is_err());
        assert!(store.0.is_poisoned());
        store
    }

    fn stored_len(store: &InMemoryNonceStore) -> usize {
        store.0.lock().expect("lock").len()
    }

    #[test]
    fn store_types_are_send_and_sync() {
        fn assert_send_sync<T: Send + Sync + ?Sized>() {}
        assert_send_sync::<InMemoryNonceStore>();
        assert_send_sync::<dyn NonceStore>();
    }

    #[test]
    fn claim_first_use_then_replay_is_rejected() {
        let store = InMemoryNonceStore::new();
        assert_eq!(store.claim("ci", "n1", EXP, NOW), Ok(true));
        assert_eq!(store.claim("ci", "n1", EXP, NOW + 1), Ok(false));
        assert_eq!(store.claim("ci", "n1", EXP + 500, NOW + 2), Ok(false));
        assert_eq!(store.contains("ci", "n1", NOW), Ok(true));
    }

    #[test]
    fn issuer_and_nonce_are_scoped_together() {
        let store = InMemoryNonceStore::new();
        assert_eq!(store.claim("issuer-a", "shared", EXP, NOW), Ok(true));
        assert_eq!(store.claim("issuer-b", "shared", EXP, NOW), Ok(true));
        assert_eq!(store.claim("issuer-a", "other", EXP, NOW), Ok(true));
        assert_eq!(store.claim("issuer-b", "shared", EXP, NOW), Ok(false));
        assert_eq!(stored_len(&store), 3);
    }

    #[test]
    fn claim_rejects_empty_issuer_or_nonce_and_stores_nothing() {
        let store = InMemoryNonceStore::new();
        assert!(matches!(
            store.claim("", "n1", EXP, NOW),
            Err(NonceStoreError::Validation(_))
        ));
        assert!(matches!(
            store.claim("ci", "", EXP, NOW),
            Err(NonceStoreError::Validation(_))
        ));
        assert_eq!(stored_len(&store), 0);
    }

    #[test]
    fn claim_rejects_expired_or_boundary_exp_and_stores_nothing() {
        let store = InMemoryNonceStore::new();
        assert!(matches!(
            store.claim("ci", "n1", NOW, NOW),
            Err(NonceStoreError::Validation(_))
        ));
        assert!(matches!(
            store.claim("ci", "n1", NOW - 1, NOW),
            Err(NonceStoreError::Validation(_))
        ));
        assert_eq!(stored_len(&store), 0);
        assert_eq!(store.claim("ci", "n1", NOW + 1, NOW), Ok(true));
    }

    #[test]
    fn expired_entry_is_reclaimed_by_a_new_claim() {
        let store = InMemoryNonceStore::new();
        assert_eq!(store.claim("ci", "n1", NOW + 10, NOW), Ok(true));
        assert_eq!(store.claim("ci", "n1", NOW + 50, NOW + 9), Ok(false));
        // At NOW + 10 the first entry is expired (exp <= now) and is replaced.
        assert_eq!(store.claim("ci", "n1", NOW + 100, NOW + 10), Ok(true));
        assert_eq!(store.contains("ci", "n1", NOW + 99), Ok(true));
        assert_eq!(store.claim("ci", "n1", NOW + 200, NOW + 99), Ok(false));
    }

    #[test]
    fn contains_respects_expiry_boundary_and_validates_input() {
        let store = InMemoryNonceStore::new();
        assert_eq!(store.contains("ci", "n1", NOW), Ok(false));
        assert_eq!(store.claim("ci", "n1", NOW + 10, NOW), Ok(true));
        assert_eq!(store.contains("ci", "n1", NOW + 9), Ok(true));
        assert_eq!(store.contains("ci", "n1", NOW + 10), Ok(false));
        assert!(matches!(
            store.contains("", "n1", NOW),
            Err(NonceStoreError::Validation(_))
        ));
        assert!(matches!(
            store.contains("ci", "", NOW),
            Err(NonceStoreError::Validation(_))
        ));
    }

    #[test]
    fn prune_removes_only_expired_entries() {
        let store = InMemoryNonceStore::new();
        assert_eq!(store.claim("ci", "early", NOW + 5, NOW), Ok(true));
        assert_eq!(store.claim("ci", "boundary", NOW + 10, NOW), Ok(true));
        assert_eq!(store.claim("ci", "active", NOW + 11, NOW), Ok(true));
        assert_eq!(store.prune(NOW + 10), Ok(2));
        assert_eq!(store.prune(NOW + 10), Ok(0));
        assert_eq!(stored_len(&store), 1);
        assert_eq!(store.contains("ci", "active", NOW + 10), Ok(true));
        assert_eq!(store.claim("ci", "active", NOW + 99, NOW + 10), Ok(false));
    }

    #[test]
    fn claim_batch_empty_is_claimed() {
        let store = InMemoryNonceStore::new();
        assert_eq!(store.claim_batch(&[], NOW), Ok(BatchClaimOutcome::Claimed));
        assert_eq!(stored_len(&store), 0);
    }

    #[test]
    fn claim_batch_claims_every_entry() {
        let store = InMemoryNonceStore::new();
        let batch = vec![entry("ci", "n1", EXP), entry("human", "n2", EXP)];
        assert_eq!(store.claim_batch(&batch, NOW), Ok(BatchClaimOutcome::Claimed));
        assert_eq!(store.contains("ci", "n1", NOW), Ok(true));
        assert_eq!(store.contains("human", "n2", NOW), Ok(true));
        assert_eq!(
            store.claim_batch(&batch, NOW),
            Ok(BatchClaimOutcome::Conflict("ci".to_string(), "n1".to_string()))
        );
    }

    #[test]
    fn claim_batch_rolls_back_on_second_entry_conflict() {
        let store = InMemoryNonceStore::new();
        assert_eq!(store.claim("human", "n2", EXP, NOW), Ok(true));
        let batch = vec![
            entry("ci", "n1", EXP),
            entry("human", "n2", EXP),
            entry("sec", "n3", EXP),
        ];
        assert_eq!(
            store.claim_batch(&batch, NOW),
            Ok(BatchClaimOutcome::Conflict("human".to_string(), "n2".to_string()))
        );
        // Zero entries of the conflicting batch were consumed.
        assert_eq!(store.contains("ci", "n1", NOW), Ok(false));
        assert_eq!(store.contains("sec", "n3", NOW), Ok(false));
        assert_eq!(stored_len(&store), 1);
    }

    #[test]
    fn claim_batch_in_batch_duplicate_is_conflict_and_consumes_nothing() {
        let store = InMemoryNonceStore::new();
        let batch = vec![
            entry("ci", "n1", EXP),
            entry("human", "n2", EXP),
            entry("ci", "n1", EXP + 1),
        ];
        assert_eq!(
            store.claim_batch(&batch, NOW),
            Ok(BatchClaimOutcome::Conflict("ci".to_string(), "n1".to_string()))
        );
        assert_eq!(stored_len(&store), 0);
    }

    #[test]
    fn claim_batch_reports_first_conflict_in_batch_order() {
        let store = InMemoryNonceStore::new();
        assert_eq!(store.claim("b", "2", EXP, NOW), Ok(true));
        assert_eq!(store.claim("d", "4", EXP, NOW), Ok(true));
        let batch = vec![
            entry("a", "1", EXP),
            entry("b", "2", EXP),
            entry("c", "3", EXP),
            entry("d", "4", EXP),
        ];
        assert_eq!(
            store.claim_batch(&batch, NOW),
            Ok(BatchClaimOutcome::Conflict("b".to_string(), "2".to_string()))
        );
    }

    #[test]
    fn claim_batch_validation_error_consumes_nothing() {
        let store = InMemoryNonceStore::new();
        let bad_exp = vec![entry("ci", "n1", EXP), entry("human", "n2", NOW)];
        assert!(matches!(
            store.claim_batch(&bad_exp, NOW),
            Err(NonceStoreError::Validation(_))
        ));
        let empty_nonce = vec![entry("ci", "n1", EXP), entry("human", "", EXP)];
        assert!(matches!(
            store.claim_batch(&empty_nonce, NOW),
            Err(NonceStoreError::Validation(_))
        ));
        let empty_issuer = vec![entry("", "n0", EXP)];
        assert!(matches!(
            store.claim_batch(&empty_issuer, NOW),
            Err(NonceStoreError::Validation(_))
        ));
        assert_eq!(stored_len(&store), 0);
    }

    #[test]
    fn claim_batch_reclaims_expired_entries() {
        let store = InMemoryNonceStore::new();
        assert_eq!(store.claim("ci", "n1", NOW + 10, NOW), Ok(true));
        let batch = vec![entry("ci", "n1", NOW + 500), entry("human", "n2", NOW + 500)];
        assert_eq!(
            store.claim_batch(&batch, NOW + 5),
            Ok(BatchClaimOutcome::Conflict("ci".to_string(), "n1".to_string()))
        );
        assert_eq!(store.claim_batch(&batch, NOW + 10), Ok(BatchClaimOutcome::Claimed));
        assert_eq!(store.contains("ci", "n1", NOW + 499), Ok(true));
    }

    #[test]
    fn poisoned_mutex_fails_closed_on_every_method() {
        let store = poisoned_store();
        assert!(matches!(
            store.claim("ci", "n1", EXP, NOW),
            Err(NonceStoreError::Storage(_))
        ));
        assert!(matches!(
            store.claim_batch(&[entry("ci", "n1", EXP)], NOW),
            Err(NonceStoreError::Storage(_))
        ));
        assert!(matches!(
            store.claim_batch(&[], NOW),
            Err(NonceStoreError::Storage(_))
        ));
        assert!(matches!(
            store.contains("ci", "n1", NOW),
            Err(NonceStoreError::Storage(_))
        ));
        assert!(matches!(store.prune(NOW), Err(NonceStoreError::Storage(_))));
        // The guard is never recovered: the mutex stays poisoned.
        assert!(store.0.is_poisoned());
    }

    #[test]
    fn error_messages_name_the_failure_kind() {
        let validation = NonceStoreError::Validation("empty nonce".to_string());
        let storage = NonceStoreError::Storage("offline".to_string());
        assert_eq!(validation.to_string(), "nonce store validation error: empty nonce");
        assert_eq!(storage.to_string(), "nonce store storage error: offline");
        assert_ne!(validation, storage);
        assert_eq!(validation.clone(), validation);
    }

    #[test]
    fn verify_and_claim_allows_valid_bundle_and_claims_admitted_nonces() {
        let fx = Fixture::new();
        let store = InMemoryNonceStore::new();
        let req = fx.valid_request("n1", "n2");
        let out = verify_and_claim_action(&req, &store);
        assert!(out.allowed, "violations: {:?}", out.violations);
        assert_eq!(out.accepted_attestation_count, 2);
        assert!(out.rejected_attestations.is_empty());
        assert_eq!(store.contains("ci-runner", "n1", NOW), Ok(true));
        assert_eq!(store.contains("human-approver", "n2", NOW), Ok(true));
        assert_eq!(out, verify_action(&fx.valid_request("n3", "n4")));
    }

    #[test]
    fn verify_and_claim_rejects_replay_of_same_bundle() {
        let fx = Fixture::new();
        let store = InMemoryNonceStore::new();
        let req = fx.valid_request("n1", "n2");
        assert!(verify_and_claim_action(&req, &store).allowed);

        let replay = verify_and_claim_action(&req, &store);
        assert!(!replay.allowed);
        assert_eq!(replay.accepted_attestation_count, 1);
        assert_eq!(replay.rejected_attestations.len(), 1);
        let rejected = &replay.rejected_attestations[0];
        assert_eq!(rejected.reason, REASON_REPLAY_NONCE);
        assert_eq!(rejected.index, 0);
        assert_eq!(rejected.issuer, "ci-runner");
        assert_eq!(rejected.nonce, "n1");
        assert_eq!(rejected.predicate, "tests_passed");
        let violation = replay
            .violations
            .iter()
            .find(|v| v.rule_id == RULE_ID_REPLAY_PROTECTION)
            .expect("replay_protection violation");
        assert_eq!(violation.entity_key, "payments");
        assert_eq!(violation.event_id, "deploy-1");
        assert_eq!(violation.witness_event_ids, vec!["att:ci-runner:n1".to_string()]);
        assert_eq!(stored_len(&store), 2);
    }

    #[test]
    fn verify_and_claim_partial_overlap_burns_no_sibling_nonce() {
        let fx = Fixture::new();
        let store = InMemoryNonceStore::new();
        assert!(verify_and_claim_action(&fx.valid_request("n1", "n2"), &store).allowed);

        // A fresh ci nonce combined with the already-claimed human nonce.
        let overlap = verify_and_claim_action(&fx.valid_request("n9", "n2"), &store);
        assert!(!overlap.allowed);
        assert_eq!(overlap.rejected_attestations[0].index, 1);
        assert_eq!(overlap.rejected_attestations[0].nonce, "n2");
        assert_eq!(store.contains("ci-runner", "n9", NOW), Ok(false));
        assert_eq!(stored_len(&store), 2);
    }

    #[test]
    fn verify_and_claim_invalid_signature_makes_no_store_call() {
        let fx = Fixture::new();
        let store = ScriptedStore::default();
        let mut tampered = fx.ci("n1");
        tampered.payload.state_hash = "sha:evil".to_string();
        let req = fx.request(vec![tampered, fx.human("n2")]);
        let out = verify_and_claim_action(&req, &store);
        assert!(!out.allowed);
        assert_eq!(out.rejected_attestations[0].reason, "invalid_signature");
        assert_eq!(store.calls(), 0);
        assert_eq!(stored_len(&store.inner), 0);
    }

    #[test]
    fn verify_and_claim_rule_denial_makes_no_store_call() {
        let fx = Fixture::new();
        let store = ScriptedStore::default();
        let req = fx.request(vec![fx.ci("n1")]);
        let out = verify_and_claim_action(&req, &store);
        assert!(!out.allowed);
        assert_eq!(out, verify_action(&req));
        assert_eq!(store.calls(), 0);
    }

    #[test]
    fn verify_and_claim_zero_admitted_makes_no_store_call() {
        let fx = Fixture::new();
        let store = ScriptedStore::default();
        let mut req = fx.request(vec![]);
        req.rules.clear();
        let out = verify_and_claim_action(&req, &store);
        assert!(out.allowed);
        assert_eq!(out.accepted_attestation_count, 0);
        assert_eq!(store.calls(), 0);
    }

    #[test]
    fn verify_and_claim_claims_only_admitted_attestations() {
        let fx = Fixture::new();
        let store = ScriptedStore::default();
        let mut forged = fx.ci("n-forged");
        forged.signature_hex = "00".repeat(64);
        let req = fx.request(vec![fx.ci("n1"), forged, fx.human("n2")]);
        let out = verify_and_claim_action(&req, &store);
        assert!(out.allowed, "violations: {:?}", out.violations);
        assert_eq!(out.rejected_attestations.len(), 1);
        assert_eq!(out.rejected_attestations[0].index, 1);
        assert_eq!(store.calls(), 1);
        assert_eq!(stored_len(&store.inner), 2);
        assert_eq!(store.inner.contains("ci-runner", "n-forged", NOW), Ok(false));
    }

    #[test]
    fn verify_and_claim_store_error_fails_closed() {
        let fx = Fixture::new();
        let store = ScriptedStore {
            fail: true,
            ..Default::default()
        };
        let out = verify_and_claim_action(&fx.valid_request("n1", "n2"), &store);
        assert!(!out.allowed);
        assert_eq!(store.calls(), 1);
        assert_eq!(out.violations.len(), 1);
        assert_eq!(out.violations[0].rule_id, RULE_ID_NONCE_STORE_ERROR);
        assert!(out.violations[0].message.contains("backend offline"));
        assert!(out.rejected_attestations.is_empty());
    }

    #[test]
    fn verify_and_claim_poisoned_store_fails_closed() {
        let fx = Fixture::new();
        let store = poisoned_store();
        let out = verify_and_claim_action(&fx.valid_request("n1", "n2"), store.as_ref());
        assert!(!out.allowed);
        assert!(out
            .violations
            .iter()
            .any(|v| v.rule_id == RULE_ID_NONCE_STORE_ERROR));
    }

    #[test]
    fn verify_and_claim_store_conflict_maps_to_matching_attestation() {
        let fx = Fixture::new();
        let store = ScriptedStore {
            force_conflict: Some(("human-approver".to_string(), "n2".to_string())),
            ..Default::default()
        };
        let out = verify_and_claim_action(&fx.valid_request("n1", "n2"), &store);
        assert!(!out.allowed);
        assert_eq!(out.accepted_attestation_count, 1);
        assert_eq!(out.rejected_attestations.len(), 1);
        assert_eq!(out.rejected_attestations[0].index, 1);
        assert_eq!(out.rejected_attestations[0].predicate, "human_approved");
        assert_eq!(out.rejected_attestations[0].reason, REASON_REPLAY_NONCE);
        assert_eq!(out.violations.len(), 1);
        assert_eq!(out.violations[0].rule_id, RULE_ID_REPLAY_PROTECTION);
    }

    #[test]
    fn concurrent_claim_race_admits_exactly_one_thread() {
        const THREADS: usize = 16;
        let store = InMemoryNonceStore::new();
        let barrier = Barrier::new(THREADS);
        let results: Vec<Result<bool, NonceStoreError>> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..THREADS)
                .map(|_| {
                    scope.spawn(|| {
                        barrier.wait();
                        store.claim("ci", "race", EXP, NOW)
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().expect("thread panicked"))
                .collect()
        });
        assert_eq!(results.iter().filter(|r| **r == Ok(true)).count(), 1);
        assert_eq!(
            results.iter().filter(|r| **r == Ok(false)).count(),
            THREADS - 1
        );
    }

    #[test]
    fn concurrent_verify_and_claim_race_admits_exactly_one_bundle() {
        const THREADS: usize = 12;
        let fx = Fixture::new();
        let req = fx.valid_request("race-ci", "race-human");
        let store = InMemoryNonceStore::new();
        let barrier = Barrier::new(THREADS);
        let outcomes: Vec<VerifyOutcome> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..THREADS)
                .map(|_| {
                    scope.spawn(|| {
                        barrier.wait();
                        verify_and_claim_action(&req, &store)
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().expect("thread panicked"))
                .collect()
        });
        let allowed = outcomes.iter().filter(|o| o.allowed).count();
        assert_eq!(allowed, 1);
        assert_eq!(outcomes.len() - allowed, THREADS - 1);
        for denied in outcomes.iter().filter(|o| !o.allowed) {
            assert!(denied
                .violations
                .iter()
                .any(|v| v.rule_id == RULE_ID_REPLAY_PROTECTION));
            assert!(denied
                .rejected_attestations
                .iter()
                .any(|r| r.reason == REASON_REPLAY_NONCE));
        }
        assert_eq!(stored_len(&store), 2);
    }

    #[test]
    fn concurrent_overlapping_batches_never_partially_claim() {
        const THREADS: usize = 8;
        let store = InMemoryNonceStore::new();
        let barrier = Barrier::new(THREADS);
        // Every batch shares the nonce "shared" and owns one private nonce.
        let batches: Vec<Vec<(String, String, u64)>> = (0..THREADS)
            .map(|i| {
                vec![
                    entry("ci", &format!("private-{i}"), EXP),
                    entry("human", "shared", EXP),
                ]
            })
            .collect();
        let results: Vec<BatchClaimOutcome> = std::thread::scope(|scope| {
            let handles: Vec<_> = batches
                .iter()
                .map(|batch| {
                    let store = &store;
                    let barrier = &barrier;
                    scope.spawn(move || {
                        barrier.wait();
                        store.claim_batch(batch, NOW).expect("claim_batch")
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().expect("thread panicked"))
                .collect()
        });
        let winners: Vec<usize> = results
            .iter()
            .enumerate()
            .filter(|(_, r)| **r == BatchClaimOutcome::Claimed)
            .map(|(i, _)| i)
            .collect();
        assert_eq!(winners.len(), 1);
        for (i, result) in results.iter().enumerate() {
            let private = format!("private-{i}");
            if winners.contains(&i) {
                assert_eq!(store.contains("ci", &private, NOW), Ok(true));
            } else {
                assert_eq!(
                    *result,
                    BatchClaimOutcome::Conflict("human".to_string(), "shared".to_string())
                );
                assert_eq!(store.contains("ci", &private, NOW), Ok(false));
            }
        }
        assert_eq!(stored_len(&store), 2);
    }
}
