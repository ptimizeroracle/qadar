//! Pure-Rust WebAuthn / FIDO2 P-256 (ES256) Hardware Passkey Verification.
//!
//! Verifies WebAuthn `navigator.credentials.get()` assertions signed by
//! hardware-bound ECDSA P-256 (secp256r1 / ES256) keys (YubiKey, Touch ID,
//! Windows Hello, iCloud Keychain passkeys) with `#![forbid(unsafe_code)]`
//! and full `wasm32-unknown-unknown` compatibility.
//!
//! Strictly fail-closed on:
//! - Malformed hex encoding or invalid SEC1 P-256 public keys
//! - Truncated `authenticatorData` (`< 37` bytes)
//! - Missing User Presence (`UP`, bit `0x01`) flag
//! - Missing User Verification (`UV`, bit `0x04`) flag when `require_uv == true`
//! - Malformed `clientDataJSON`, wrong `type` (must be `"webauthn.get"`), or
//!   mismatched/empty `challenge`
//! - Invalid signature encoding (accepts ASN.1 DER or 64-byte raw `r||s`) or
//!   failed P-256 ECDSA verification over `authenticatorData || SHA-256(clientDataJSON)`

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Minimum length of WebAuthn `authenticatorData`:
/// 32-byte `rpIdHash` + 1-byte `flags` + 4-byte big-endian `signCount`.
pub const MIN_AUTHENTICATOR_DATA_LEN: usize = 37;

/// Authenticator data flag bit 0: User Present (UP).
pub const AUTH_DATA_FLAG_UP: u8 = 0x01;

/// Authenticator data flag bit 2: User Verified (UV — biometric / PIN).
pub const AUTH_DATA_FLAG_UV: u8 = 0x04;

/// Errors returned during WebAuthn P-256 assertion signing or verification.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum WebAuthnError {
    #[error("invalid hex encoding: {0}")]
    InvalidHex(String),
    #[error("invalid P-256 SEC1 public key: {0}")]
    InvalidPublicKey(String),
    #[error("invalid P-256 signing key: {0}")]
    InvalidSigningKey(String),
    #[error("authenticator_data too short: expected >= {MIN_AUTHENTICATOR_DATA_LEN} bytes, got {actual}")]
    InvalidAuthenticatorDataLength { actual: usize },
    #[error("authenticator_data missing User Presence (UP) flag")]
    UserPresenceNotSet,
    #[error("authenticator_data missing User Verification (UV) flag")]
    UserVerificationNotSet,
    #[error("invalid client_data_json: {0}")]
    InvalidClientDataJson(String),
    #[error("invalid client_data_json type: expected \"webauthn.get\", got \"{actual}\"")]
    InvalidClientDataType { actual: String },
    #[error("client_data_json challenge mismatch")]
    ChallengeMismatch,
    #[error("invalid ECDSA signature encoding: {0}")]
    InvalidSignatureEncoding(String),
    #[error("P-256 ECDSA signature verification failed")]
    SignatureVerificationFailed,
}

/// WebAuthn `AuthenticatorAssertionResponse` payload carried inside a
/// `webauthn-es256` [`crate::attestation::SignedAttestation`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebAuthnAssertion {
    /// Hex-encoded raw `authenticatorData` bytes (`>= 37` bytes).
    pub authenticator_data_hex: String,
    /// Exact UTF-8 `clientDataJSON` string signed by the authenticator.
    pub client_data_json: String,
    /// Hex-encoded ECDSA P-256 signature (either ASN.1 DER or 64-byte raw `r||s`).
    pub signature_hex: String,
}

#[derive(Debug, Deserialize)]
struct CollectedClientData {
    #[serde(rename = "type")]
    typ: String,
    challenge: String,
}

/// Compute the WebAuthn challenge bound to canonical attestation payload bytes:
/// unpadded base64url of `SHA-256(canonical_payload_bytes)`.
pub fn payload_challenge_b64url(canonical_payload_bytes: &[u8]) -> String {
    let digest = Sha256::digest(canonical_payload_bytes);
    URL_SAFE_NO_PAD.encode(digest)
}

/// Verify a WebAuthn P-256 (ES256) hardware passkey assertion strictly fail-closed.
///
/// Steps enforced:
/// 1. Parse `client_data_json`, verify `type == "webauthn.get"` and
///    `challenge == expected_challenge_b64url` (non-empty).
/// 2. Decode `authenticator_data_hex` (`>= 37` bytes), verify `UP` (`0x01`) is
///    set, and if `require_uv`, verify `UV` (`0x04`) is set.
/// 3. Decode `pubkey_sec1_hex` via `p256::ecdsa::VerifyingKey::from_sec1_bytes`.
/// 4. Decode `signature_hex` as either 64-byte raw `r||s` or ASN.1 DER.
/// 5. Construct `signed_data = authenticator_data || SHA-256(client_data_json)`
///    and verify the P-256 ECDSA signature over `signed_data`.
pub fn verify_webauthn_assertion(
    assertion: &WebAuthnAssertion,
    pubkey_sec1_hex: &str,
    expected_challenge_b64url: &str,
    require_uv: bool,
) -> Result<(), WebAuthnError> {
    if expected_challenge_b64url.is_empty() {
        return Err(WebAuthnError::ChallengeMismatch);
    }

    // 1. Parse and validate clientDataJSON.
    let client_data: CollectedClientData = serde_json::from_str(&assertion.client_data_json)
        .map_err(|e| WebAuthnError::InvalidClientDataJson(e.to_string()))?;

    if client_data.typ != "webauthn.get" {
        return Err(WebAuthnError::InvalidClientDataType {
            actual: client_data.typ,
        });
    }
    if client_data.challenge != expected_challenge_b64url {
        return Err(WebAuthnError::ChallengeMismatch);
    }

    // 2. Decode authenticatorData and validate length + UP/UV flags.
    let auth_data = hex::decode(assertion.authenticator_data_hex.trim())
        .map_err(|e| WebAuthnError::InvalidHex(e.to_string()))?;
    if auth_data.len() < MIN_AUTHENTICATOR_DATA_LEN {
        return Err(WebAuthnError::InvalidAuthenticatorDataLength {
            actual: auth_data.len(),
        });
    }

    let flags = auth_data[32];
    if (flags & AUTH_DATA_FLAG_UP) == 0 {
        return Err(WebAuthnError::UserPresenceNotSet);
    }
    if require_uv && (flags & AUTH_DATA_FLAG_UV) == 0 {
        return Err(WebAuthnError::UserVerificationNotSet);
    }

    // 3. Parse SEC1 P-256 public key (33-byte compressed or 65-byte uncompressed).
    let pub_bytes = hex::decode(pubkey_sec1_hex.trim())
        .map_err(|e| WebAuthnError::InvalidHex(e.to_string()))?;
    let verifying_key = VerifyingKey::from_sec1_bytes(&pub_bytes)
        .map_err(|e| WebAuthnError::InvalidPublicKey(e.to_string()))?;

    // 4. Parse ECDSA signature (64-byte raw r||s OR ASN.1 DER).
    let sig_bytes = hex::decode(assertion.signature_hex.trim())
        .map_err(|e| WebAuthnError::InvalidHex(e.to_string()))?;
    let signature = parse_p256_signature(&sig_bytes)?;

    // 5. Verify P-256 ECDSA over `authenticatorData || SHA-256(clientDataJSON)`.
    let client_data_hash = Sha256::digest(assertion.client_data_json.as_bytes());
    let mut signed_data = Vec::with_capacity(auth_data.len() + client_data_hash.len());
    signed_data.extend_from_slice(&auth_data);
    signed_data.extend_from_slice(&client_data_hash);

    verifying_key
        .verify(&signed_data, &signature)
        .map_err(|_| WebAuthnError::SignatureVerificationFailed)
}

fn parse_p256_signature(sig_bytes: &[u8]) -> Result<Signature, WebAuthnError> {
    if sig_bytes.len() == 64 {
        Signature::from_slice(sig_bytes)
            .or_else(|_| Signature::from_der(sig_bytes))
            .map_err(|e| WebAuthnError::InvalidSignatureEncoding(e.to_string()))
    } else {
        Signature::from_der(sig_bytes)
            .map_err(|e| WebAuthnError::InvalidSignatureEncoding(e.to_string()))
    }
}

/// Derive the uncompressed 65-byte SEC1 P-256 public key hex (`04 || x || y`)
/// from a 32-byte P-256 scalar private key hex.
pub fn p256_pubkey_sec1_hex_from_secret(secret_key_hex: &str) -> Result<String, WebAuthnError> {
    let raw = hex::decode(secret_key_hex.trim())
        .map_err(|e| WebAuthnError::InvalidHex(e.to_string()))?;
    let signing_key = SigningKey::from_slice(&raw)
        .map_err(|e| WebAuthnError::InvalidSigningKey(e.to_string()))?;
    let verifying_key = signing_key.verifying_key();
    Ok(hex::encode(verifying_key.to_encoded_point(false).as_bytes()))
}

/// Build and sign a WebAuthn P-256 assertion using a 32-byte P-256 scalar key.
///
/// Useful for deterministic verification tests, hardware-passkey emulators,
/// and cross-language test vectors.
pub fn sign_webauthn_assertion(
    secret_key_hex: &str,
    rp_id: &str,
    origin: &str,
    challenge_b64url: &str,
    flags: u8,
    sign_count: u32,
    der_encoded: bool,
) -> Result<WebAuthnAssertion, WebAuthnError> {
    let raw = hex::decode(secret_key_hex.trim())
        .map_err(|e| WebAuthnError::InvalidHex(e.to_string()))?;
    let signing_key = SigningKey::from_slice(&raw)
        .map_err(|e| WebAuthnError::InvalidSigningKey(e.to_string()))?;

    let rp_id_hash = Sha256::digest(rp_id.as_bytes());
    let mut auth_data = Vec::with_capacity(MIN_AUTHENTICATOR_DATA_LEN);
    auth_data.extend_from_slice(&rp_id_hash);
    auth_data.push(flags);
    auth_data.extend_from_slice(&sign_count.to_be_bytes());

    let client_data_json = serde_json::json!({
        "type": "webauthn.get",
        "challenge": challenge_b64url,
        "origin": origin,
        "crossOrigin": false,
    })
    .to_string();

    let client_data_hash = Sha256::digest(client_data_json.as_bytes());
    let mut signed_data = Vec::with_capacity(auth_data.len() + client_data_hash.len());
    signed_data.extend_from_slice(&auth_data);
    signed_data.extend_from_slice(&client_data_hash);

    let sig: Signature = signing_key.sign(&signed_data);
    let signature_hex = if der_encoded {
        hex::encode(sig.to_der().as_bytes())
    } else {
        hex::encode(sig.to_bytes())
    };

    Ok(WebAuthnAssertion {
        authenticator_data_hex: hex::encode(auth_data),
        client_data_json,
        signature_hex,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic 32-byte P-256 test scalar (NEVER use in production).
    const TEST_SK_1: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const TEST_SK_2: &str = "2222222222222222222222222222222222222222222222222222222222222222";

    #[test]
    fn payload_challenge_is_unpadded_base64url_sha256() {
        let challenge = payload_challenge_b64url(b"{\"entity_key\":\"payments\"}");
        // SHA-256 is 32 bytes => 43 unpadded base64url chars, no '=' padding.
        assert_eq!(challenge.len(), 43);
        assert!(!challenge.contains('='));
        assert!(!challenge.contains('+'));
        assert!(!challenge.contains('/'));
    }

    #[test]
    fn verify_valid_der_and_raw_assertions_end_to_end() {
        let pk_hex = p256_pubkey_sec1_hex_from_secret(TEST_SK_1).expect("pubkey");
        let challenge = payload_challenge_b64url(b"canonical-payload-bytes");

        // 1. ASN.1 DER signature (standard browser/YubiKey WebAuthn format).
        let der_assertion = sign_webauthn_assertion(
            TEST_SK_1,
            "qadar.local",
            "https://qadar.local",
            &challenge,
            AUTH_DATA_FLAG_UP | AUTH_DATA_FLAG_UV,
            1,
            true,
        )
        .expect("sign der");
        assert!(verify_webauthn_assertion(&der_assertion, &pk_hex, &challenge, true).is_ok());

        // 2. 64-byte raw r||s signature.
        let raw_assertion = sign_webauthn_assertion(
            TEST_SK_1,
            "qadar.local",
            "https://qadar.local",
            &challenge,
            AUTH_DATA_FLAG_UP | AUTH_DATA_FLAG_UV,
            2,
            false,
        )
        .expect("sign raw");
        assert_eq!(raw_assertion.signature_hex.len(), 128);
        assert!(verify_webauthn_assertion(&raw_assertion, &pk_hex, &challenge, true).is_ok());

        // 3. Compressed 33-byte SEC1 public key also works.
        let sk_bytes = hex::decode(TEST_SK_1).unwrap();
        let sk = SigningKey::from_slice(&sk_bytes).unwrap();
        let compressed_pk_hex = hex::encode(sk.verifying_key().to_encoded_point(true).as_bytes());
        assert_eq!(compressed_pk_hex.len(), 66);
        assert!(
            verify_webauthn_assertion(&der_assertion, &compressed_pk_hex, &challenge, true).is_ok()
        );
    }

    #[test]
    fn tampered_client_data_json_rejected() {
        let pk_hex = p256_pubkey_sec1_hex_from_secret(TEST_SK_1).expect("pubkey");
        let challenge = payload_challenge_b64url(b"payload-1");
        let mut assertion = sign_webauthn_assertion(
            TEST_SK_1,
            "qadar.local",
            "https://qadar.local",
            &challenge,
            AUTH_DATA_FLAG_UP | AUTH_DATA_FLAG_UV,
            1,
            true,
        )
        .expect("sign");

        // Tamper origin inside clientDataJSON while keeping challenge intact.
        assertion.client_data_json = assertion
            .client_data_json
            .replace("https://qadar.local", "https://evil.example");
        assert_eq!(
            verify_webauthn_assertion(&assertion, &pk_hex, &challenge, true),
            Err(WebAuthnError::SignatureVerificationFailed)
        );
    }

    #[test]
    fn missing_up_or_uv_flags_rejected() {
        let pk_hex = p256_pubkey_sec1_hex_from_secret(TEST_SK_1).expect("pubkey");
        let challenge = payload_challenge_b64url(b"payload-uv");

        // Missing UP (flags = 0x04, UV only).
        let no_up = sign_webauthn_assertion(
            TEST_SK_1,
            "qadar.local",
            "https://qadar.local",
            &challenge,
            AUTH_DATA_FLAG_UV,
            1,
            true,
        )
        .expect("sign");
        assert_eq!(
            verify_webauthn_assertion(&no_up, &pk_hex, &challenge, false),
            Err(WebAuthnError::UserPresenceNotSet)
        );

        // UP set, UV unset (flags = 0x01).
        let no_uv = sign_webauthn_assertion(
            TEST_SK_1,
            "qadar.local",
            "https://qadar.local",
            &challenge,
            AUTH_DATA_FLAG_UP,
            1,
            true,
        )
        .expect("sign");
        assert_eq!(
            verify_webauthn_assertion(&no_uv, &pk_hex, &challenge, true),
            Err(WebAuthnError::UserVerificationNotSet)
        );
        // Succeeds only when require_uv == false.
        assert!(verify_webauthn_assertion(&no_uv, &pk_hex, &challenge, false).is_ok());
    }

    #[test]
    fn wrong_challenge_wrong_type_and_wrong_key_rejected() {
        let pk1 = p256_pubkey_sec1_hex_from_secret(TEST_SK_1).expect("pk1");
        let pk2 = p256_pubkey_sec1_hex_from_secret(TEST_SK_2).expect("pk2");
        let challenge = payload_challenge_b64url(b"payload-a");
        let other_challenge = payload_challenge_b64url(b"payload-b");

        let assertion = sign_webauthn_assertion(
            TEST_SK_1,
            "qadar.local",
            "https://qadar.local",
            &challenge,
            AUTH_DATA_FLAG_UP | AUTH_DATA_FLAG_UV,
            1,
            true,
        )
        .expect("sign");

        // Wrong expected challenge.
        assert_eq!(
            verify_webauthn_assertion(&assertion, &pk1, &other_challenge, true),
            Err(WebAuthnError::ChallengeMismatch)
        );

        // Wrong public key.
        assert_eq!(
            verify_webauthn_assertion(&assertion, &pk2, &challenge, true),
            Err(WebAuthnError::SignatureVerificationFailed)
        );

        // Wrong WebAuthn type ("webauthn.create" instead of "webauthn.get").
        let mut wrong_type = assertion.clone();
        wrong_type.client_data_json = wrong_type
            .client_data_json
            .replace("webauthn.get", "webauthn.create");
        assert_eq!(
            verify_webauthn_assertion(&wrong_type, &pk1, &challenge, true),
            Err(WebAuthnError::InvalidClientDataType {
                actual: "webauthn.create".to_string()
            })
        );

        // Truncated authenticatorData (< 37 bytes).
        let mut short_auth = assertion;
        short_auth.authenticator_data_hex = "00".repeat(36);
        assert_eq!(
            verify_webauthn_assertion(&short_auth, &pk1, &challenge, true),
            Err(WebAuthnError::InvalidAuthenticatorDataLength { actual: 36 })
        );
    }
}
