//! Signed Bilateral Execution Receipts.
//!
//! After a receiving effect server executes (or denies) a Proof-Carrying Action,
//! it signs a canonical [`ExecutionReceiptPayload`] with its Ed25519 key so the
//! orchestrator, auditor, or downstream verifier gets cryptographic,
//! tamper-evident non-repudiation of the exact action, verdict, proof bundle,
//! and execution timestamp.
//!
//! Pure Rust, `#![forbid(unsafe_code)]`, strictly fail-closed (`verify_strict`).

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Errors returned during bilateral execution receipt signing or verification.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ReceiptError {
    #[error("invalid hex encoding: {0}")]
    InvalidHex(String),
    #[error("invalid key length: expected {expected} bytes, got {actual}")]
    InvalidKeyLength { expected: usize, actual: usize },
    #[error("invalid signature length: expected {expected} bytes, got {actual}")]
    InvalidSignatureLength { expected: usize, actual: usize },
    #[error("invalid Ed25519 public key: {0}")]
    InvalidPublicKey(String),
    #[error("Ed25519 public key is weak (small-order point)")]
    WeakPublicKey,
    #[error("Ed25519 receipt signature verification failed")]
    SignatureVerificationFailed,
    #[error("canonical receipt serialization failed: {0}")]
    SerializationError(String),
}

/// Canonical bilateral execution receipt payload.
///
/// Field declaration order is strictly alphabetical (UTF-8 lexicographical) so
/// compact `serde_json::to_vec` produces deterministic sorted-key canonical
/// JSON bytes without whitespace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionReceiptPayload {
    pub action_hash: String,
    pub allowed: bool,
    pub entity_key: String,
    pub executed_at: u64,
    pub proof_bundle_hash: String,
    pub receipt_nonce: String,
    pub receiver_id: String,
    pub state_hash: String,
    pub tool: String,
    pub verdict_hash: String,
}

/// Signed bilateral execution receipt returned by the receiving effect server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedExecutionReceipt {
    pub payload: ExecutionReceiptPayload,
    pub signature_hex: String,
}

/// Compute lowercase hex-encoded SHA-256 digest of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Produce deterministic sorted-key compact JSON bytes for signing/verifying.
pub fn canonical_receipt_bytes(payload: &ExecutionReceiptPayload) -> Result<Vec<u8>, ReceiptError> {
    serde_json::to_vec(payload).map_err(|e| ReceiptError::SerializationError(e.to_string()))
}

/// Sign an [`ExecutionReceiptPayload`] with a 32-byte hex-encoded Ed25519 signing key.
pub fn sign_receipt(
    signing_key_hex: &str,
    payload: &ExecutionReceiptPayload,
) -> Result<SignedExecutionReceipt, ReceiptError> {
    let raw = hex::decode(signing_key_hex.trim())
        .map_err(|e| ReceiptError::InvalidHex(e.to_string()))?;
    let key_bytes: [u8; 32] = raw.try_into().map_err(|v: Vec<u8>| {
        ReceiptError::InvalidKeyLength {
            expected: 32,
            actual: v.len(),
        }
    })?;

    let signing_key = SigningKey::from_bytes(&key_bytes);
    let msg = canonical_receipt_bytes(payload)?;
    let sig = signing_key.sign(&msg);

    Ok(SignedExecutionReceipt {
        payload: payload.clone(),
        signature_hex: hex::encode(sig.to_bytes()),
    })
}

/// Verify a [`SignedExecutionReceipt`] against the receiver's 32-byte hex
/// Ed25519 public key using strict verification (`verify_strict`).
pub fn verify_receipt(
    receipt: &SignedExecutionReceipt,
    receiver_pubkey_hex: &str,
) -> Result<(), ReceiptError> {
    let pub_raw = hex::decode(receiver_pubkey_hex.trim())
        .map_err(|e| ReceiptError::InvalidHex(e.to_string()))?;
    let pub_bytes: [u8; 32] = pub_raw.try_into().map_err(|v: Vec<u8>| {
        ReceiptError::InvalidKeyLength {
            expected: 32,
            actual: v.len(),
        }
    })?;
    let verifying_key = VerifyingKey::from_bytes(&pub_bytes)
        .map_err(|e| ReceiptError::InvalidPublicKey(e.to_string()))?;
    if verifying_key.is_weak() {
        return Err(ReceiptError::WeakPublicKey);
    }

    let sig_raw = hex::decode(receipt.signature_hex.trim())
        .map_err(|e| ReceiptError::InvalidHex(e.to_string()))?;
    let sig_bytes: [u8; 64] = sig_raw.try_into().map_err(|v: Vec<u8>| {
        ReceiptError::InvalidSignatureLength {
            expected: 64,
            actual: v.len(),
        }
    })?;
    let signature = Signature::from_bytes(&sig_bytes);

    let msg = canonical_receipt_bytes(&receipt.payload)?;
    verifying_key
        .verify_strict(&msg, &signature)
        .map_err(|_| ReceiptError::SignatureVerificationFailed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attestation::generate_keypair;

    fn sample_receipt_payload() -> ExecutionReceiptPayload {
        ExecutionReceiptPayload {
            action_hash: sha256_hex(b"deploy.prod:payments:sha256:def456"),
            allowed: true,
            entity_key: "payments".to_string(),
            executed_at: 1_765_000_123,
            proof_bundle_hash: sha256_hex(b"bundle-v1"),
            receipt_nonce: "rcpt-0001".to_string(),
            receiver_id: "deploy-server-eu1".to_string(),
            state_hash: "sha256:def456".to_string(),
            tool: "deploy.prod".to_string(),
            verdict_hash: sha256_hex(b"{\"allowed\":true}"),
        }
    }

    #[test]
    fn canonical_receipt_json_is_alphabetical_and_compact() {
        let payload = sample_receipt_payload();
        let text = String::from_utf8(canonical_receipt_bytes(&payload).unwrap()).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&text).unwrap();
        let keys: Vec<&String> = parsed.as_object().unwrap().keys().collect();
        let mut sorted = keys.clone();
        sorted.sort();
        assert_eq!(keys, sorted);
        assert!(!text.contains(": "));
    }

    #[test]
    fn sign_and_verify_receipt_happy_path_and_tamper_rejection() {
        let (sk, pk) = generate_keypair();
        let (_sk2, pk2) = generate_keypair();
        let payload = sample_receipt_payload();

        let signed = sign_receipt(&sk, &payload).expect("sign");
        assert_eq!(signed.signature_hex.len(), 128);
        assert!(verify_receipt(&signed, &pk).is_ok());

        // Wrong receiver pubkey fails closed.
        assert_eq!(
            verify_receipt(&signed, &pk2),
            Err(ReceiptError::SignatureVerificationFailed)
        );

        // Tampering any field fails closed.
        let mut tampered = signed;
        tampered.payload.allowed = false;
        assert_eq!(
            verify_receipt(&tampered, &pk),
            Err(ReceiptError::SignatureVerificationFailed)
        );
    }

    #[test]
    fn sha256_hex_matches_known_nist_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn weak_ed25519_small_order_pubkeys_rejected_in_verify_receipt() {
        let (sk, _pk) = generate_keypair();
        let signed = sign_receipt(&sk, &sample_receipt_payload()).expect("sign");

        for weak_pk in [
            "0100000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        ] {
            assert_eq!(
                verify_receipt(&signed, weak_pk),
                Err(ReceiptError::WeakPublicKey),
                "weak Ed25519 pubkey {weak_pk} must return WeakPublicKey"
            );
        }
    }
}
