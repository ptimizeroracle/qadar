//! Ed25519 Signed Capability Attestations (§2.2 of `docs/PLAN.md`).
//!
//! Pure Rust, `#![forbid(unsafe_code)]`, fail-closed on malformed hex, wrong
//! key/signature length, invalid Ed25519 signature (strict verification), or
//! expired timestamp (`exp <= now_epoch`).

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand_core::OsRng;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::ir::EventStatus;

/// Errors returned during attestation signing or verification.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AttestationError {
    #[error("invalid hex encoding: {0}")]
    InvalidHex(String),
    #[error("invalid key length: expected {expected} bytes, got {actual}")]
    InvalidKeyLength { expected: usize, actual: usize },
    #[error("invalid signature length: expected {expected} bytes, got {actual}")]
    InvalidSignatureLength { expected: usize, actual: usize },
    #[error("invalid Ed25519 public key: {0}")]
    InvalidPublicKey(String),
    #[error("Ed25519 signature verification failed")]
    SignatureVerificationFailed,
    #[error("attestation expired: exp={exp} <= now={now}")]
    Expired { exp: u64, now: u64 },
    #[error("canonical payload serialization failed: {0}")]
    SerializationError(String),
}

/// Canonical attestation payload.
///
/// Field declaration order is strictly alphabetical (UTF-8 lexicographical) so
/// compact `serde_json::to_vec` produces deterministic sorted-key canonical
/// JSON bytes without whitespace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestationPayload {
    #[serde(default)]
    pub action_hash: String,
    pub entity_key: String,
    pub exp: u64,
    pub issuer: String,
    pub nonce: String,
    pub predicate: String,
    pub run_id: String,
    pub seq: u64,
    #[serde(default)]
    pub state_hash: String,
    pub status: EventStatus,
}

/// Signed attestation envelope transported by the untrusted agent/harness.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedAttestation {
    pub payload: AttestationPayload,
    pub signature_hex: String,
}

/// Produce deterministic sorted-key compact JSON bytes for signing/verifying.
pub fn canonical_payload_bytes(payload: &AttestationPayload) -> Result<Vec<u8>, AttestationError> {
    serde_json::to_vec(payload).map_err(|e| AttestationError::SerializationError(e.to_string()))
}

/// Generate a fresh Ed25519 keypair as `(signing_key_hex, verifying_key_hex)`.
///
/// Both keys are 32 bytes encoded as 64 lowercase hexadecimal characters.
pub fn generate_keypair() -> (String, String) {
    let signing_key = SigningKey::generate(&mut OsRng);
    let verifying_key = signing_key.verifying_key();
    (
        hex::encode(signing_key.to_bytes()),
        hex::encode(verifying_key.to_bytes()),
    )
}

/// Sign an [`AttestationPayload`] with a 32-byte hex-encoded Ed25519 signing key.
pub fn sign_attestation(
    signing_key_hex: &str,
    payload: &AttestationPayload,
) -> Result<SignedAttestation, AttestationError> {
    let raw = hex::decode(signing_key_hex.trim())
        .map_err(|e| AttestationError::InvalidHex(e.to_string()))?;
    let key_bytes: [u8; 32] = raw.try_into().map_err(|v: Vec<u8>| {
        AttestationError::InvalidKeyLength {
            expected: 32,
            actual: v.len(),
        }
    })?;

    let signing_key = SigningKey::from_bytes(&key_bytes);
    let msg = canonical_payload_bytes(payload)?;
    let sig = signing_key.sign(&msg);

    Ok(SignedAttestation {
        payload: payload.clone(),
        signature_hex: hex::encode(sig.to_bytes()),
    })
}

/// Verify a [`SignedAttestation`] against an expected hex-encoded 32-byte
/// Ed25519 public key and current Unix epoch timestamp.
///
/// Fail-closed on:
/// - malformed hex or wrong key/signature lengths
/// - invalid/non-canonical Ed25519 public key
/// - invalid or malleable signature (`verify_strict`)
/// - expired attestation (`payload.exp <= now_epoch`)
pub fn verify_attestation(
    attestation: &SignedAttestation,
    expected_pubkey_hex: &str,
    now_epoch: u64,
) -> Result<(), AttestationError> {
    let pub_raw = hex::decode(expected_pubkey_hex.trim())
        .map_err(|e| AttestationError::InvalidHex(e.to_string()))?;
    let pub_bytes: [u8; 32] = pub_raw.try_into().map_err(|v: Vec<u8>| {
        AttestationError::InvalidKeyLength {
            expected: 32,
            actual: v.len(),
        }
    })?;
    let verifying_key = VerifyingKey::from_bytes(&pub_bytes)
        .map_err(|e| AttestationError::InvalidPublicKey(e.to_string()))?;

    let sig_raw = hex::decode(attestation.signature_hex.trim())
        .map_err(|e| AttestationError::InvalidHex(e.to_string()))?;
    let sig_bytes: [u8; 64] = sig_raw.try_into().map_err(|v: Vec<u8>| {
        AttestationError::InvalidSignatureLength {
            expected: 64,
            actual: v.len(),
        }
    })?;
    let signature = Signature::from_bytes(&sig_bytes);

    let msg = canonical_payload_bytes(&attestation.payload)?;
    verifying_key
        .verify_strict(&msg, &signature)
        .map_err(|_| AttestationError::SignatureVerificationFailed)?;

    if attestation.payload.exp <= now_epoch {
        return Err(AttestationError::Expired {
            exp: attestation.payload.exp,
            now: now_epoch,
        });
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_payload() -> AttestationPayload {
        AttestationPayload {
            action_hash: String::new(),
            entity_key: "payments".to_string(),
            exp: 1_900_000_000,
            issuer: "ci-runner".to_string(),
            nonce: "n-0001".to_string(),
            predicate: "tests_passed".to_string(),
            run_id: "run-42".to_string(),
            seq: 2,
            state_hash: "sha256:abc123".to_string(),
            status: EventStatus::Ok,
        }
    }

    #[test]
    fn canonical_json_is_sorted_and_compact() {
        let bytes = canonical_payload_bytes(&sample_payload()).expect("serialize");
        let text = String::from_utf8(bytes).expect("utf8");
        let expected = concat!(
            r#"{"action_hash":"","entity_key":"payments","exp":1900000000,"#,
            r#""issuer":"ci-runner","nonce":"n-0001","predicate":"tests_passed","#,
            r#""run_id":"run-42","seq":2,"state_hash":"sha256:abc123","status":"ok"}"#
        );
        assert_eq!(text, expected);
    }

    #[test]
    fn sign_and_verify_happy_path() {
        let (sk, pk) = generate_keypair();
        assert_eq!(sk.len(), 64);
        assert_eq!(pk.len(), 64);

        let env = sign_attestation(&sk, &sample_payload()).expect("sign");
        assert_eq!(env.signature_hex.len(), 128);
        assert!(verify_attestation(&env, &pk, 1_765_000_000).is_ok());
    }

    #[test]
    fn tampered_payload_fails_verification() {
        let (sk, pk) = generate_keypair();
        let mut env = sign_attestation(&sk, &sample_payload()).expect("sign");
        env.payload.state_hash = "sha256:def456".to_string();
        assert_eq!(
            verify_attestation(&env, &pk, 1_765_000_000),
            Err(AttestationError::SignatureVerificationFailed)
        );
    }

    #[test]
    fn wrong_pubkey_fails_verification() {
        let (sk, _pk) = generate_keypair();
        let (_sk2, pk2) = generate_keypair();
        let env = sign_attestation(&sk, &sample_payload()).expect("sign");
        assert_eq!(
            verify_attestation(&env, &pk2, 1_765_000_000),
            Err(AttestationError::SignatureVerificationFailed)
        );
    }

    #[test]
    fn expired_attestation_fails_closed() {
        let (sk, pk) = generate_keypair();
        let env = sign_attestation(&sk, &sample_payload()).expect("sign");
        // Boundary: exp == now_epoch must fail closed.
        assert_eq!(
            verify_attestation(&env, &pk, 1_900_000_000),
            Err(AttestationError::Expired {
                exp: 1_900_000_000,
                now: 1_900_000_000
            })
        );
        // Past expiry.
        assert!(matches!(
            verify_attestation(&env, &pk, 1_900_000_001),
            Err(AttestationError::Expired { .. })
        ));
    }

    #[test]
    fn malformed_hex_and_lengths_fail_closed() {
        let (sk, pk) = generate_keypair();
        let mut env = sign_attestation(&sk, &sample_payload()).expect("sign");

        assert!(matches!(
            sign_attestation("not-hex!", &sample_payload()),
            Err(AttestationError::InvalidHex(_))
        ));
        assert!(matches!(
            sign_attestation("deadbeef", &sample_payload()),
            Err(AttestationError::InvalidKeyLength {
                expected: 32,
                actual: 4
            })
        ));
        assert!(matches!(
            verify_attestation(&env, "deadbeef", 0),
            Err(AttestationError::InvalidKeyLength {
                expected: 32,
                actual: 4
            })
        ));

        env.signature_hex = "abcd".to_string();
        assert!(matches!(
            verify_attestation(&env, &pk, 0),
            Err(AttestationError::InvalidSignatureLength {
                expected: 64,
                actual: 2
            })
        ));
    }
}
