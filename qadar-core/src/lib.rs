//! qadar-core crate root.
//!
//! Pure Rust temporal verification kernel (Past-Time FO-LTL over canonical
//! agent trajectory events + Ed25519 / WebAuthn P-256 Proof-Carrying Actions +
//! Signed Bilateral Execution Receipts) exposed to Python via a minimal
//! JSON-in/JSON-out PyO3 surface and to JS/TS via wasm-bindgen.
//!
//! All domain logic lives in pure Rust modules with ZERO PyO3 dependency so
//! Kani and proptest verify the engine directly without crossing FFI.
#![forbid(unsafe_code)]

pub mod attestation;
pub mod ir;
pub mod oidc;
pub mod receipt;
pub mod store;
pub mod temporal;
pub mod verify;
pub mod webauthn;

pub use crate::store::{
    verify_and_claim_action, BatchClaimOutcome, InMemoryNonceStore, NonceStore, NonceStoreError,
};

#[cfg(any(test, kani))]
mod proofs;

#[cfg(test)]
mod fuzz_tests;

#[cfg(any(feature = "python", feature = "wasm"))]
use serde::Serialize;

#[cfg(feature = "python")]
use pyo3::exceptions::PyValueError;
#[cfg(feature = "python")]
use pyo3::prelude::*;

#[cfg(feature = "python")]
use crate::attestation::{
    canonical_payload_bytes, generate_keypair, sign_attestation, AttestationPayload,
};
#[cfg(any(feature = "python", feature = "wasm"))]
use crate::attestation::{verify_attestation_with_policy, SignedAttestation};
#[cfg(feature = "python")]
use crate::ir::CanonicalEvent;
#[cfg(any(feature = "python", feature = "wasm"))]
use crate::oidc::{
    verify_github_oidc_jwt, verify_signed_key_set, GithubOidcClaims, GithubOidcPolicy,
    JwksSnapshot, SignedKeySet,
};
#[cfg(feature = "python")]
use crate::oidc::{sign_key_set, KeySetPayload};
#[cfg(feature = "python")]
use crate::receipt::{sign_receipt, ExecutionReceiptPayload};
#[cfg(any(feature = "python", feature = "wasm"))]
use crate::receipt::{verify_receipt, SignedExecutionReceipt};
#[cfg(feature = "python")]
use crate::temporal::{evaluate_trace_rules, RuleSpec};
#[cfg(feature = "python")]
use crate::verify::{verify_action, VerifyActionRequest};
#[cfg(feature = "python")]
use crate::webauthn::payload_challenge_b64url;
#[cfg(any(feature = "python", feature = "wasm"))]
use crate::webauthn::{verify_webauthn_assertion, WebAuthnAssertion, WebAuthnPolicy};

#[cfg(any(feature = "python", feature = "wasm"))]
#[derive(Serialize)]
struct VerifyStatusResponse {
    valid: bool,
    error: Option<String>,
}

#[cfg(any(feature = "python", feature = "wasm"))]
#[derive(Serialize)]
struct VerifyOidcResponse {
    valid: bool,
    claims: Option<GithubOidcClaims>,
    error: Option<String>,
}

#[cfg(any(feature = "python", feature = "wasm"))]
fn verify_oidc_jwt_response(
    raw_jwt: &str,
    snapshot_json: &str,
    policy_json: &str,
    now_epoch: u64,
    revoked_kids_json: Option<&str>,
    issuer_alias: &str,
) -> VerifyOidcResponse {
    let snapshot = match serde_json::from_str::<JwksSnapshot>(snapshot_json) {
        Ok(parsed) => parsed,
        Err(err) => {
            return VerifyOidcResponse {
                valid: false,
                claims: None,
                error: Some(format!("invalid jwks_snapshot_json: {err}")),
            };
        }
    };
    let policy = match serde_json::from_str::<GithubOidcPolicy>(policy_json) {
        Ok(parsed) => parsed,
        Err(err) => {
            return VerifyOidcResponse {
                valid: false,
                claims: None,
                error: Some(format!("invalid oidc_policy_json: {err}")),
            };
        }
    };
    let revoked_kids: Vec<String> = match revoked_kids_json {
        Some(raw) => match serde_json::from_str::<Vec<String>>(raw) {
            Ok(parsed) => parsed,
            Err(err) => {
                return VerifyOidcResponse {
                    valid: false,
                    claims: None,
                    error: Some(format!("invalid revoked_kids_json: {err}")),
                };
            }
        },
        None => Vec::new(),
    };

    match verify_github_oidc_jwt(
        raw_jwt,
        &snapshot,
        &policy,
        now_epoch,
        &revoked_kids,
        issuer_alias,
    ) {
        Ok(verified) => VerifyOidcResponse {
            valid: true,
            claims: Some(verified.into_claims()),
            error: None,
        },
        Err(err) => VerifyOidcResponse {
            valid: false,
            claims: None,
            error: Some(err.to_string()),
        },
    }
}

#[cfg(any(feature = "python", feature = "wasm"))]
fn verify_signed_key_set_response(
    key_set_json: &str,
    authority_pubkey_hex: &str,
    now_epoch: u64,
) -> VerifyStatusResponse {
    match serde_json::from_str::<SignedKeySet>(key_set_json) {
        Ok(key_set) => match verify_signed_key_set(&key_set, authority_pubkey_hex, now_epoch) {
            Ok(()) => VerifyStatusResponse {
                valid: true,
                error: None,
            },
            Err(err) => VerifyStatusResponse {
                valid: false,
                error: Some(err.to_string()),
            },
        },
        Err(err) => VerifyStatusResponse {
            valid: false,
            error: Some(format!("invalid key_set_json: {err}")),
        },
    }
}

#[cfg(any(feature = "python", feature = "wasm"))]
fn verify_attestation_response(
    envelope_json: &str,
    pubkey_hex: &str,
    now_epoch: u64,
    policy_json: Option<&str>,
) -> VerifyStatusResponse {
    let policy = match policy_json {
        Some(raw) => match serde_json::from_str::<WebAuthnPolicy>(raw) {
            Ok(parsed) => Some(parsed),
            Err(err) => {
                return VerifyStatusResponse {
                    valid: false,
                    error: Some(format!("invalid policy_json: {err}")),
                };
            }
        },
        None => None,
    };

    match serde_json::from_str::<SignedAttestation>(envelope_json) {
        Ok(envelope) => {
            match verify_attestation_with_policy(&envelope, pubkey_hex, now_epoch, policy.as_ref())
            {
                Ok(()) => VerifyStatusResponse {
                    valid: true,
                    error: None,
                },
                Err(err) => VerifyStatusResponse {
                    valid: false,
                    error: Some(err.to_string()),
                },
            }
        }
        Err(err) => VerifyStatusResponse {
            valid: false,
            error: Some(format!("invalid envelope_json: {err}")),
        },
    }
}

#[cfg(any(feature = "python", feature = "wasm"))]
fn verify_webauthn_response(
    assertion_json: &str,
    pubkey_sec1_hex: &str,
    expected_challenge_b64url: &str,
    policy_json: &str,
) -> VerifyStatusResponse {
    let policy = match serde_json::from_str::<WebAuthnPolicy>(policy_json) {
        Ok(parsed) => parsed,
        Err(err) => {
            return VerifyStatusResponse {
                valid: false,
                error: Some(format!("invalid policy_json: {err}")),
            };
        }
    };

    match serde_json::from_str::<WebAuthnAssertion>(assertion_json) {
        Ok(assertion) => match verify_webauthn_assertion(
            &assertion,
            pubkey_sec1_hex,
            expected_challenge_b64url,
            &policy,
        ) {
            Ok(_verified) => VerifyStatusResponse {
                valid: true,
                error: None,
            },
            Err(err) => VerifyStatusResponse {
                valid: false,
                error: Some(err.to_string()),
            },
        },
        Err(err) => VerifyStatusResponse {
            valid: false,
            error: Some(format!("invalid assertion_json: {err}")),
        },
    }
}

#[cfg(any(feature = "python", feature = "wasm"))]
fn verify_receipt_response(receipt_json: &str, pubkey_hex: &str) -> VerifyStatusResponse {
    match serde_json::from_str::<SignedExecutionReceipt>(receipt_json) {
        Ok(receipt) => match verify_receipt(&receipt, pubkey_hex) {
            Ok(()) => VerifyStatusResponse {
                valid: true,
                error: None,
            },
            Err(err) => VerifyStatusResponse {
                valid: false,
                error: Some(err.to_string()),
            },
        },
        Err(err) => VerifyStatusResponse {
            valid: false,
            error: Some(format!("invalid receipt_json: {err}")),
        },
    }
}

/// Generate a fresh Ed25519 keypair as `(signing_key_hex, verifying_key_hex)`.
#[cfg(feature = "python")]
#[pyfunction]
fn keygen() -> (String, String) {
    generate_keypair()
}

/// Sign a JSON-encoded `AttestationPayload` with a 32-byte hex Ed25519 signing key.
/// Returns a JSON-encoded `SignedAttestation`.
#[cfg(feature = "python")]
#[pyfunction]
fn sign_attestation_json(signing_key_hex: &str, payload_json: &str) -> PyResult<String> {
    let payload: AttestationPayload = serde_json::from_str(payload_json)
        .map_err(|e| PyValueError::new_err(format!("invalid payload_json: {e}")))?;
    let signed = sign_attestation(signing_key_hex, &payload)
        .map_err(|e| PyValueError::new_err(format!("signing failed: {e}")))?;
    serde_json::to_string(&signed)
        .map_err(|e| PyValueError::new_err(format!("serialization failed: {e}")))
}

/// Verify a JSON-encoded `SignedAttestation` against `pubkey_hex`, `now_epoch`,
/// and an optional JSON-encoded `WebAuthnPolicy` (required for `webauthn-es256`).
///
/// Fail-closed: returns JSON `{"valid": true, "error": null}` on success, or
/// `{"valid": false, "error": "<reason>"}` on any parse/policy/crypto/expiry failure.
#[cfg(feature = "python")]
#[pyfunction]
#[pyo3(signature = (envelope_json, pubkey_hex, now_epoch, policy_json=None))]
fn verify_attestation_json(
    envelope_json: &str,
    pubkey_hex: &str,
    now_epoch: u64,
    policy_json: Option<&str>,
) -> PyResult<String> {
    let resp = verify_attestation_response(envelope_json, pubkey_hex, now_epoch, policy_json);
    serde_json::to_string(&resp)
        .map_err(|e| PyValueError::new_err(format!("serialization failed: {e}")))
}

/// Verify a JSON-encoded `WebAuthnAssertion` against a SEC1 P-256 public key
/// and a JSON-encoded `WebAuthnPolicy` per W3C WebAuthn Level 3 (§7.2).
///
/// Fail-closed: returns JSON `{"valid": true, "error": null}` on success, or
/// `{"valid": false, "error": "<reason>"}` on any parse/policy/flag/crypto failure.
#[cfg(feature = "python")]
#[pyfunction]
fn verify_webauthn_json(
    assertion_json: &str,
    pubkey_sec1_hex: &str,
    expected_challenge_b64url: &str,
    policy_json: &str,
) -> PyResult<String> {
    let resp = verify_webauthn_response(
        assertion_json,
        pubkey_sec1_hex,
        expected_challenge_b64url,
        policy_json,
    );
    serde_json::to_string(&resp)
        .map_err(|e| PyValueError::new_err(format!("serialization failed: {e}")))
}

/// Compute the unpadded base64url SHA-256 WebAuthn challenge for a JSON-encoded
/// `AttestationPayload` (canonicalized before hashing).
#[cfg(feature = "python")]
#[pyfunction]
fn payload_challenge_b64url_py(payload_json: &str) -> PyResult<String> {
    let payload: AttestationPayload = serde_json::from_str(payload_json)
        .map_err(|e| PyValueError::new_err(format!("invalid payload_json: {e}")))?;
    let canonical = canonical_payload_bytes(&payload)
        .map_err(|e| PyValueError::new_err(format!("canonicalization failed: {e}")))?;
    Ok(payload_challenge_b64url(&canonical))
}

/// Sign a JSON-encoded `ExecutionReceiptPayload` with a 32-byte hex Ed25519 signing key.
/// Returns a JSON-encoded `SignedExecutionReceipt`.
#[cfg(feature = "python")]
#[pyfunction]
fn sign_receipt_json(signing_key_hex: &str, payload_json: &str) -> PyResult<String> {
    let payload: ExecutionReceiptPayload = serde_json::from_str(payload_json)
        .map_err(|e| PyValueError::new_err(format!("invalid payload_json: {e}")))?;
    let signed = sign_receipt(signing_key_hex, &payload)
        .map_err(|e| PyValueError::new_err(format!("receipt signing failed: {e}")))?;
    serde_json::to_string(&signed)
        .map_err(|e| PyValueError::new_err(format!("serialization failed: {e}")))
}

/// Verify a JSON-encoded `SignedExecutionReceipt` against the receiver's Ed25519 pubkey hex.
///
/// Fail-closed: returns JSON `{"valid": true, "error": null}` on success, or
/// `{"valid": false, "error": "<reason>"}` on any parse/crypto failure.
#[cfg(feature = "python")]
#[pyfunction]
fn verify_receipt_json(receipt_json: &str, pubkey_hex: &str) -> PyResult<String> {
    let resp = verify_receipt_response(receipt_json, pubkey_hex);
    serde_json::to_string(&resp)
        .map_err(|e| PyValueError::new_err(format!("serialization failed: {e}")))
}

/// Evaluate JSON-encoded `Vec<RuleSpec>` over JSON-encoded `Vec<CanonicalEvent>`.
/// Returns JSON-encoded `TraceEvalResult`.
#[cfg(feature = "python")]
#[pyfunction]
fn evaluate_trace_json(events_json: &str, rules_json: &str) -> PyResult<String> {
    let events: Vec<CanonicalEvent> = serde_json::from_str(events_json)
        .map_err(|e| PyValueError::new_err(format!("invalid events_json: {e}")))?;
    let rules: Vec<RuleSpec> = serde_json::from_str(rules_json)
        .map_err(|e| PyValueError::new_err(format!("invalid rules_json: {e}")))?;
    let result = evaluate_trace_rules(&events, &rules)
        .map_err(|e| PyValueError::new_err(format!("temporal evaluation failed: {e}")))?;
    serde_json::to_string(&result)
        .map_err(|e| PyValueError::new_err(format!("serialization failed: {e}")))
}

/// Verify a JSON-encoded `VerifyActionRequest` (Proof-Carrying Action mode).
/// Returns JSON-encoded `VerifyOutcome`.
#[cfg(feature = "python")]
#[pyfunction]
fn verify_action_json(request_json: &str) -> PyResult<String> {
    let req: VerifyActionRequest = serde_json::from_str(request_json)
        .map_err(|e| PyValueError::new_err(format!("invalid request_json: {e}")))?;
    let outcome = verify_action(&req);
    serde_json::to_string(&outcome)
        .map_err(|e| PyValueError::new_err(format!("serialization failed: {e}")))
}

/// Verify a GitHub Actions OIDC RS256 JWT against a pinned `JwksSnapshot` and
/// `GithubOidcPolicy`. Returns JSON `{"valid": bool, "claims": {...}|null, "error": str|null}`.
#[cfg(feature = "python")]
#[pyfunction]
#[pyo3(signature = (raw_jwt, jwks_snapshot_json, oidc_policy_json, now_epoch, revoked_kids_json=None, issuer_alias=""))]
fn verify_oidc_jwt_json(
    raw_jwt: &str,
    jwks_snapshot_json: &str,
    oidc_policy_json: &str,
    now_epoch: u64,
    revoked_kids_json: Option<&str>,
    issuer_alias: &str,
) -> PyResult<String> {
    let resp = verify_oidc_jwt_response(
        raw_jwt,
        jwks_snapshot_json,
        oidc_policy_json,
        now_epoch,
        revoked_kids_json,
        issuer_alias,
    );
    serde_json::to_string(&resp)
        .map_err(|e| PyValueError::new_err(format!("serialization failed: {e}")))
}

/// Sign a JSON-encoded `KeySetPayload` with a 32-byte hex Ed25519 signing key.
#[cfg(feature = "python")]
#[pyfunction]
fn sign_key_set_json(signing_key_hex: &str, payload_json: &str) -> PyResult<String> {
    let payload: KeySetPayload = serde_json::from_str(payload_json)
        .map_err(|e| PyValueError::new_err(format!("invalid payload_json: {e}")))?;
    let signed = sign_key_set(signing_key_hex, &payload)
        .map_err(|e| PyValueError::new_err(format!("key set signing failed: {e}")))?;
    serde_json::to_string(&signed)
        .map_err(|e| PyValueError::new_err(format!("serialization failed: {e}")))
}

/// Verify a JSON-encoded `SignedKeySet` against an authority Ed25519 pubkey hex.
#[cfg(feature = "python")]
#[pyfunction]
fn verify_signed_key_set_json(
    key_set_json: &str,
    authority_pubkey_hex: &str,
    now_epoch: u64,
) -> PyResult<String> {
    let resp = verify_signed_key_set_response(key_set_json, authority_pubkey_hex, now_epoch);
    serde_json::to_string(&resp)
        .map_err(|e| PyValueError::new_err(format!("serialization failed: {e}")))
}

/// Module entrypoint. Maturin builds an importable native module `qadar_core`.
#[cfg(feature = "python")]
#[pymodule]
fn qadar_core(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    m.add_function(wrap_pyfunction!(keygen, m)?)?;
    m.add_function(wrap_pyfunction!(sign_attestation_json, m)?)?;
    m.add_function(wrap_pyfunction!(verify_attestation_json, m)?)?;
    m.add_function(wrap_pyfunction!(verify_webauthn_json, m)?)?;
    m.add_function(wrap_pyfunction!(payload_challenge_b64url_py, m)?)?;
    m.add_function(wrap_pyfunction!(sign_receipt_json, m)?)?;
    m.add_function(wrap_pyfunction!(verify_receipt_json, m)?)?;
    m.add_function(wrap_pyfunction!(evaluate_trace_json, m)?)?;
    m.add_function(wrap_pyfunction!(verify_action_json, m)?)?;
    m.add_function(wrap_pyfunction!(verify_oidc_jwt_json, m)?)?;
    m.add_function(wrap_pyfunction!(sign_key_set_json, m)?)?;
    m.add_function(wrap_pyfunction!(verify_signed_key_set_json, m)?)?;
    Ok(())
}

/// WebAssembly (wasm-bindgen) JSON-in/JSON-out surface mirroring the PyO3 API.
#[cfg(feature = "wasm")]
pub mod wasm {
    use wasm_bindgen::prelude::*;

    use crate::ir::CanonicalEvent;
    use crate::temporal::{evaluate_trace_rules, RuleSpec};
    use crate::verify::{verify_action, VerifyActionRequest};
    use crate::{
        verify_attestation_response, verify_oidc_jwt_response, verify_receipt_response,
        verify_signed_key_set_response, verify_webauthn_response,
    };

    /// Verify a JSON-encoded `VerifyActionRequest` (Proof-Carrying Action mode).
    /// Returns JSON-encoded `VerifyOutcome`.
    #[wasm_bindgen]
    pub fn wasm_verify_action_json(request_json: &str) -> Result<String, JsValue> {
        let req: VerifyActionRequest = serde_json::from_str(request_json)
            .map_err(|e| JsValue::from_str(&format!("invalid request_json: {e}")))?;
        let outcome = verify_action(&req);
        serde_json::to_string(&outcome)
            .map_err(|e| JsValue::from_str(&format!("serialization failed: {e}")))
    }

    /// Evaluate JSON-encoded `Vec<RuleSpec>` over JSON-encoded `Vec<CanonicalEvent>`.
    /// Returns JSON-encoded `TraceEvalResult`.
    #[wasm_bindgen]
    pub fn wasm_evaluate_trace_json(
        events_json: &str,
        rules_json: &str,
    ) -> Result<String, JsValue> {
        let events: Vec<CanonicalEvent> = serde_json::from_str(events_json)
            .map_err(|e| JsValue::from_str(&format!("invalid events_json: {e}")))?;
        let rules: Vec<RuleSpec> = serde_json::from_str(rules_json)
            .map_err(|e| JsValue::from_str(&format!("invalid rules_json: {e}")))?;
        let result = evaluate_trace_rules(&events, &rules)
            .map_err(|e| JsValue::from_str(&format!("temporal evaluation failed: {e}")))?;
        serde_json::to_string(&result)
            .map_err(|e| JsValue::from_str(&format!("serialization failed: {e}")))
    }

    /// Verify a JSON-encoded `SignedAttestation` against `pubkey_hex`, `now_epoch`,
    /// and an optional JSON-encoded `WebAuthnPolicy` (required for `webauthn-es256`).
    ///
    /// Fail-closed: returns JSON `{"valid": true, "error": null}` on success, or
    /// `{"valid": false, "error": "<reason>"}` on any parse/policy/crypto/expiry failure.
    #[wasm_bindgen]
    pub fn wasm_verify_attestation_json(
        envelope_json: &str,
        pubkey_hex: &str,
        now_epoch: u64,
        policy_json: Option<String>,
    ) -> String {
        let resp = verify_attestation_response(
            envelope_json,
            pubkey_hex,
            now_epoch,
            policy_json.as_deref(),
        );
        serde_json::to_string(&resp)
            .unwrap_or_else(|_| r#"{"valid":false,"error":"serialization failed"}"#.to_string())
    }

    /// Verify a JSON-encoded `WebAuthnAssertion` against a SEC1 P-256 public key
    /// and a JSON-encoded `WebAuthnPolicy` per W3C WebAuthn Level 3 (§7.2).
    ///
    /// Fail-closed: returns JSON `{"valid": true, "error": null}` on success, or
    /// `{"valid": false, "error": "<reason>"}` on any parse/policy/flag/crypto failure.
    #[wasm_bindgen]
    pub fn wasm_verify_webauthn_json(
        assertion_json: &str,
        pubkey_sec1_hex: &str,
        expected_challenge_b64url: &str,
        policy_json: &str,
    ) -> String {
        let resp = verify_webauthn_response(
            assertion_json,
            pubkey_sec1_hex,
            expected_challenge_b64url,
            policy_json,
        );
        serde_json::to_string(&resp)
            .unwrap_or_else(|_| r#"{"valid":false,"error":"serialization failed"}"#.to_string())
    }

    /// Verify a JSON-encoded `SignedExecutionReceipt` against the receiver's Ed25519 pubkey hex.
    ///
    /// Fail-closed: returns JSON `{"valid": true, "error": null}` on success, or
    /// `{"valid": false, "error": "<reason>"}` on any parse/crypto failure.
    #[wasm_bindgen]
    pub fn wasm_verify_receipt_json(receipt_json: &str, pubkey_hex: &str) -> String {
        let resp = verify_receipt_response(receipt_json, pubkey_hex);
        serde_json::to_string(&resp)
            .unwrap_or_else(|_| r#"{"valid":false,"error":"serialization failed"}"#.to_string())
    }

    /// Verify a GitHub Actions OIDC RS256 JWT against a pinned `JwksSnapshot`
    /// and `GithubOidcPolicy` in WebAssembly.
    #[wasm_bindgen]
    pub fn wasm_verify_oidc_jwt_json(
        raw_jwt: &str,
        jwks_snapshot_json: &str,
        oidc_policy_json: &str,
        now_epoch: u64,
        revoked_kids_json: Option<String>,
        issuer_alias: Option<String>,
    ) -> String {
        let resp = verify_oidc_jwt_response(
            raw_jwt,
            jwks_snapshot_json,
            oidc_policy_json,
            now_epoch,
            revoked_kids_json.as_deref(),
            issuer_alias.as_deref().unwrap_or(""),
        );
        serde_json::to_string(&resp)
            .unwrap_or_else(|_| r#"{"valid":false,"claims":null,"error":"serialization failed"}"#.to_string())
    }

    /// Verify a JSON-encoded `SignedKeySet` against an authority Ed25519 pubkey hex.
    #[wasm_bindgen]
    pub fn wasm_verify_signed_key_set_json(
        key_set_json: &str,
        authority_pubkey_hex: &str,
        now_epoch: u64,
    ) -> String {
        let resp = verify_signed_key_set_response(key_set_json, authority_pubkey_hex, now_epoch);
        serde_json::to_string(&resp)
            .unwrap_or_else(|_| r#"{"valid":false,"error":"serialization failed"}"#.to_string())
    }

    /// Return the `qadar-core` crate version string.
    #[wasm_bindgen]
    pub fn wasm_version() -> String {
        env!("CARGO_PKG_VERSION").to_string()
    }
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "python")]
    use super::*;

    #[test]
    fn crate_compiles_with_forbid_unsafe() {
        assert_eq!(env!("CARGO_PKG_NAME"), "qadar-core");
    }

    #[cfg(feature = "python")]
    #[test]
    fn ffi_helpers_json_round_trip() {
        let (sk, pk) = keygen();
        let payload_json = r#"{
            "action_hash": "",
            "entity_key": "payments",
            "exp": 1900000000,
            "issuer": "ci-runner",
            "nonce": "n1",
            "predicate": "tests_passed",
            "run_id": "r1",
            "seq": 1,
            "state_hash": "sha:abc",
            "status": "ok"
        }"#;
        let signed_json = sign_attestation_json(&sk, payload_json).expect("sign");
        let verify_json =
            verify_attestation_json(&signed_json, &pk, 1_765_000_000, None).expect("verify");
        assert!(verify_json.contains("\"valid\":true"));

        // Challenge helper + WebAuthn JSON verification round-trip.
        let challenge = payload_challenge_b64url_py(payload_json).expect("challenge");
        assert_eq!(challenge.len(), 43);
        let p256_sk = "5555555555555555555555555555555555555555555555555555555555555555";
        let p256_pk = crate::webauthn::p256_pubkey_sec1_hex_from_secret(p256_sk).expect("p256 pk");
        let assertion = crate::webauthn::sign_webauthn_assertion(
            p256_sk,
            "qadar.local",
            "https://qadar.local",
            &challenge,
            crate::webauthn::AUTH_DATA_FLAG_UP | crate::webauthn::AUTH_DATA_FLAG_UV,
            1,
            true,
        )
        .expect("wa sign");
        let wa_json = serde_json::to_string(&assertion).expect("wa json");
        let policy_json = serde_json::to_string(&WebAuthnPolicy::new(
            "qadar.local",
            vec!["https://qadar.local".to_string()],
        ))
        .expect("policy json");
        let wa_verify =
            verify_webauthn_json(&wa_json, &p256_pk, &challenge, &policy_json).expect("wa ver");
        assert!(wa_verify.contains("\"valid\":true"));
        let wa_bad_policy =
            verify_webauthn_json(&wa_json, &p256_pk, &challenge, "{bad-json").expect("wa bad");
        assert!(wa_bad_policy.contains("\"valid\":false"));

        // Bilateral execution receipt round-trip.
        let receipt_payload_json = r#"{
            "action_hash": "a1",
            "allowed": true,
            "entity_key": "payments",
            "executed_at": 1765000001,
            "proof_bundle_hash": "b1",
            "receipt_nonce": "rn1",
            "receiver_id": "srv-eu1",
            "state_hash": "sha:abc",
            "tool": "deploy.prod",
            "verdict_hash": "v1"
        }"#;
        let signed_rcpt = sign_receipt_json(&sk, receipt_payload_json).expect("sign receipt");
        let verify_rcpt = verify_receipt_json(&signed_rcpt, &pk).expect("verify receipt");
        assert!(verify_rcpt.contains("\"valid\":true"));
    }
}
