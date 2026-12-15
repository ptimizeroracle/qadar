//! qadar-core crate root.
//!
//! Pure Rust temporal verification kernel (Past-Time FO-LTL over canonical
//! agent trajectory events + Ed25519 Proof-Carrying Actions) exposed to Python
//! via a minimal JSON-in/JSON-out PyO3 surface.
//!
//! All domain logic lives in pure Rust modules with ZERO PyO3 dependency so
//! Kani and proptest verify the engine directly without crossing FFI.
#![forbid(unsafe_code)]

pub mod attestation;
pub mod ir;
pub mod temporal;
pub mod verify;

#[cfg(any(test, kani))]
mod proofs;

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use serde::Serialize;

use crate::attestation::{
    generate_keypair, sign_attestation, verify_attestation, AttestationPayload, SignedAttestation,
};
use crate::ir::CanonicalEvent;
use crate::temporal::{evaluate_trace_rules, RuleSpec};
use crate::verify::{verify_action, VerifyActionRequest};

#[derive(Serialize)]
struct AttestationVerifyResponse {
    valid: bool,
    error: Option<String>,
}

/// Generate a fresh Ed25519 keypair as `(signing_key_hex, verifying_key_hex)`.
#[pyfunction]
fn keygen() -> (String, String) {
    generate_keypair()
}

/// Sign a JSON-encoded `AttestationPayload` with a 32-byte hex Ed25519 signing key.
/// Returns a JSON-encoded `SignedAttestation`.
#[pyfunction]
fn sign_attestation_json(signing_key_hex: &str, payload_json: &str) -> PyResult<String> {
    let payload: AttestationPayload = serde_json::from_str(payload_json)
        .map_err(|e| PyValueError::new_err(format!("invalid payload_json: {e}")))?;
    let signed = sign_attestation(signing_key_hex, &payload)
        .map_err(|e| PyValueError::new_err(format!("signing failed: {e}")))?;
    serde_json::to_string(&signed)
        .map_err(|e| PyValueError::new_err(format!("serialization failed: {e}")))
}

/// Verify a JSON-encoded `SignedAttestation` against `pubkey_hex` and `now_epoch`.
///
/// Fail-closed: returns JSON `{"valid": true, "error": null}` on success, or
/// `{"valid": false, "error": "<reason>"}` on any parse/crypto/expiry failure.
#[pyfunction]
fn verify_attestation_json(
    envelope_json: &str,
    pubkey_hex: &str,
    now_epoch: u64,
) -> PyResult<String> {
    let resp = match serde_json::from_str::<SignedAttestation>(envelope_json) {
        Ok(envelope) => match verify_attestation(&envelope, pubkey_hex, now_epoch) {
            Ok(()) => AttestationVerifyResponse {
                valid: true,
                error: None,
            },
            Err(err) => AttestationVerifyResponse {
                valid: false,
                error: Some(err.to_string()),
            },
        },
        Err(err) => AttestationVerifyResponse {
            valid: false,
            error: Some(format!("invalid envelope_json: {err}")),
        },
    };
    serde_json::to_string(&resp)
        .map_err(|e| PyValueError::new_err(format!("serialization failed: {e}")))
}

/// Evaluate JSON-encoded `Vec<RuleSpec>` over JSON-encoded `Vec<CanonicalEvent>`.
/// Returns JSON-encoded `TraceEvalResult`.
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
#[pyfunction]
fn verify_action_json(request_json: &str) -> PyResult<String> {
    let req: VerifyActionRequest = serde_json::from_str(request_json)
        .map_err(|e| PyValueError::new_err(format!("invalid request_json: {e}")))?;
    let outcome = verify_action(&req);
    serde_json::to_string(&outcome)
        .map_err(|e| PyValueError::new_err(format!("serialization failed: {e}")))
}

/// Module entrypoint. Maturin builds an importable native module `qadar_core`.
#[pymodule]
fn qadar_core(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    m.add_function(wrap_pyfunction!(keygen, m)?)?;
    m.add_function(wrap_pyfunction!(sign_attestation_json, m)?)?;
    m.add_function(wrap_pyfunction!(verify_attestation_json, m)?)?;
    m.add_function(wrap_pyfunction!(evaluate_trace_json, m)?)?;
    m.add_function(wrap_pyfunction!(verify_action_json, m)?)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crate_compiles_with_forbid_unsafe() {
        assert_eq!(env!("CARGO_PKG_NAME"), "qadar-core");
    }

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
            verify_attestation_json(&signed_json, &pk, 1_765_000_000).expect("verify");
        assert!(verify_json.contains("\"valid\":true"));
    }
}
