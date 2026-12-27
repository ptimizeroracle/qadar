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
use crate::webauthn::{
    payload_challenge_b64url, verify_webauthn_assertion, WebAuthnAssertion, WebAuthnPolicy,
};

/// Supported signature algorithm identifier for Ed25519 attestations.
pub const ALG_ED25519: &str = "ed25519";

/// Supported signature algorithm identifier for WebAuthn P-256 (ES256) hardware passkeys.
pub const ALG_WEBAUTHN_ES256: &str = "webauthn-es256";

/// Supported signature algorithm identifier for keyless GitHub Actions OIDC RS256 JWTs.
pub const ALG_GITHUB_OIDC_RS256: &str = "github-oidc-rs256";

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
    #[error("Ed25519 public key is weak (small-order point)")]
    WeakPublicKey,
    #[error("Ed25519 signature verification failed")]
    SignatureVerificationFailed,
    #[error("unsupported attestation algorithm: {0}")]
    UnsupportedAlgorithm(String),
    #[error("missing WebAuthnPolicy for webauthn-es256 attestation")]
    MissingWebAuthnPolicy,
    #[error("missing webauthn assertion payload for webauthn-es256 attestation")]
    MissingWebAuthnAssertion,
    #[error("webauthn verification failed: {0}")]
    WebAuthnFailed(String),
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
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub aud: String,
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
///
/// Backwards-compatible multi-algorithm envelope:
/// - `alg` defaults to `""` (treated identically to `"ed25519"`).
/// - `kid` enables issuer key rotation (`"<issuer>#<kid>"` lookup in `trusted_issuers`).
/// - `webauthn` carries a FIDO2/WebAuthn ES256 assertion when `alg == "webauthn-es256"`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedAttestation {
    pub payload: AttestationPayload,
    #[serde(default)]
    pub signature_hex: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub alg: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub kid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webauthn: Option<WebAuthnAssertion>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oidc_jwt: Option<String>,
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
        alg: String::new(),
        kid: String::new(),
        webauthn: None,
        oidc_jwt: None,
    })
}

/// Verify a [`SignedAttestation`] against an expected hex-encoded public key
/// (32-byte Ed25519 key for `""`/`"ed25519"`, or SEC1 P-256 key for
/// `"webauthn-es256"`) and current Unix epoch timestamp.
///
/// Delegates to [`verify_attestation_with_policy`] with `webauthn_policy = None`
/// (which fails closed on `"webauthn-es256"` attestations).
pub fn verify_attestation(
    attestation: &SignedAttestation,
    expected_pubkey_hex: &str,
    now_epoch: u64,
) -> Result<(), AttestationError> {
    verify_attestation_with_policy(attestation, expected_pubkey_hex, now_epoch, None)
}

/// Verify a [`SignedAttestation`] with an optional [`WebAuthnPolicy`] for
/// `"webauthn-es256"` hardware passkey attestations.
///
/// Fail-closed on:
/// - unsupported `alg` value
/// - malformed hex or wrong key/signature lengths
/// - invalid, non-canonical, or weak/small-order Ed25519 public key (`vk.is_weak()`)
/// - missing [`WebAuthnPolicy`] when `alg == "webauthn-es256"`
/// - invalid or malleable signature (`verify_strict` for Ed25519, full W3C
///   WebAuthn Level 3 §7.2 verification for `"webauthn-es256"`)
/// - expired attestation (`payload.exp <= now_epoch`)
pub fn verify_attestation_with_policy(
    attestation: &SignedAttestation,
    expected_pubkey_hex: &str,
    now_epoch: u64,
    webauthn_policy: Option<&WebAuthnPolicy>,
) -> Result<(), AttestationError> {
    let msg = canonical_payload_bytes(&attestation.payload)?;

    match attestation.alg.as_str() {
        "" | ALG_ED25519 => {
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
            if verifying_key.is_weak() {
                return Err(AttestationError::WeakPublicKey);
            }

            let sig_raw = hex::decode(attestation.signature_hex.trim())
                .map_err(|e| AttestationError::InvalidHex(e.to_string()))?;
            let sig_bytes: [u8; 64] = sig_raw.try_into().map_err(|v: Vec<u8>| {
                AttestationError::InvalidSignatureLength {
                    expected: 64,
                    actual: v.len(),
                }
            })?;
            let signature = Signature::from_bytes(&sig_bytes);

            verifying_key
                .verify_strict(&msg, &signature)
                .map_err(|_| AttestationError::SignatureVerificationFailed)?;
        }
        ALG_WEBAUTHN_ES256 => {
            let policy = webauthn_policy.ok_or(AttestationError::MissingWebAuthnPolicy)?;
            let assertion = attestation
                .webauthn
                .as_ref()
                .ok_or(AttestationError::MissingWebAuthnAssertion)?;
            let expected_challenge = payload_challenge_b64url(&msg);
            let _verified = verify_webauthn_assertion(
                assertion,
                expected_pubkey_hex,
                &expected_challenge,
                policy,
            )
            .map_err(|e| AttestationError::WebAuthnFailed(e.to_string()))?;
        }
        other => {
            return Err(AttestationError::UnsupportedAlgorithm(other.to_string()));
        }
    }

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
            aud: String::new(),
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
    fn canonical_json_includes_aud_alphabetically_when_present() {
        let mut payload = sample_payload();
        payload.aud = "https://deploy.prod.internal".to_string();
        let bytes = canonical_payload_bytes(&payload).expect("serialize");
        let text = String::from_utf8(bytes).expect("utf8");
        let expected = concat!(
            r#"{"action_hash":"","aud":"https://deploy.prod.internal","entity_key":"payments","exp":1900000000,"#,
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

    #[test]
    fn weak_ed25519_small_order_pubkeys_are_rejected_immediately() {
        let (sk, _pk) = generate_keypair();
        let env = sign_attestation(&sk, &sample_payload()).expect("sign");

        // Identity point (order 1), order-4 point (all zeros), and EIGHT_TORSION[4] (order 2).
        for weak_pk in [
            "0100000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        ] {
            assert_eq!(
                verify_attestation(&env, weak_pk, 1_765_000_000),
                Err(AttestationError::WeakPublicKey),
                "weak Ed25519 pubkey {weak_pk} must return WeakPublicKey"
            );
        }
    }

    #[test]
    fn webauthn_es256_requires_policy_and_verifies_with_policy() {
        use crate::webauthn::{
            p256_pubkey_sec1_hex_from_secret, sign_webauthn_assertion, AUTH_DATA_FLAG_UP,
            AUTH_DATA_FLAG_UV,
        };

        let p256_sk = "7777777777777777777777777777777777777777777777777777777777777777";
        let p256_pk = p256_pubkey_sec1_hex_from_secret(p256_sk).unwrap();
        let payload = sample_payload();
        let challenge = payload_challenge_b64url(&canonical_payload_bytes(&payload).unwrap());
        let assertion = sign_webauthn_assertion(
            p256_sk,
            "qadar.local",
            "https://qadar.local",
            &challenge,
            AUTH_DATA_FLAG_UP | AUTH_DATA_FLAG_UV,
            1,
            true,
        )
        .unwrap();
        let env = SignedAttestation {
            payload,
            signature_hex: String::new(),
            alg: ALG_WEBAUTHN_ES256.to_string(),
            kid: "hw-1".to_string(),
            webauthn: Some(assertion),
            oidc_jwt: None,
        };

        // Missing policy fails closed.
        assert_eq!(
            verify_attestation(&env, &p256_pk, 1_765_000_000),
            Err(AttestationError::MissingWebAuthnPolicy)
        );

        // Matching policy succeeds.
        let policy = WebAuthnPolicy::new("qadar.local", vec!["https://qadar.local".to_string()]);
        assert!(verify_attestation_with_policy(&env, &p256_pk, 1_765_000_000, Some(&policy)).is_ok());
    }
}
