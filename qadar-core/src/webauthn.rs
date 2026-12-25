//! Pure-Rust W3C WebAuthn Level 3 (§7.2) P-256 (ES256) Hardware Passkey Verification.
//!
//! Verifies WebAuthn `navigator.credentials.get()` assertions signed by
//! hardware-bound ECDSA P-256 (secp256r1 / ES256) keys (YubiKey, Touch ID,
//! Windows Hello, iCloud Keychain passkeys) with `#![forbid(unsafe_code)]`
//! and full `wasm32-unknown-unknown` compatibility.
//!
//! Strictly fail-closed on:
//! - Invalid or empty [`WebAuthnPolicy`] configuration
//! - Malformed hex encoding or invalid SEC1 P-256 public keys
//! - Duplicate keys or malformed UTF-8 JSON in `clientDataJSON` (while preserving
//!   raw `clientDataJSON` bytes verbatim for `SHA-256` and ignoring unknown
//!   browser extension fields per W3C WebAuthn L3 §5.8.1)
//! - Wrong `clientDataJSON.type` (must be `"webauthn.get"`)
//! - Constant-time (`subtle::ConstantTimeEq`) `challenge` mismatch
//! - Strict `(scheme, host, port)` `origin` mismatch (rejecting userinfo, path,
//!   query, fragment, scheme mismatch, port mismatch, and label-boundary
//!   subdomain spoofs like `hermit-crab.example` vs `crab.example`)
//! - `crossOrigin == true` or unexpected `topOrigin` unless explicitly allowed
//! - `authenticatorData` length `< 37` bytes, or `!= 37` when `AT == 0 && ED == 0`
//! - Constant-time (`subtle::ConstantTimeEq`) `rpIdHash != SHA-256(expected_rp_id)`
//! - Missing User Presence (`UP`, bit `0x01`), missing User Verification (`UV`,
//!   bit `0x04`) when `require_uv == true`, inconsistent backup flags
//!   (`BS == 1 && BE == 0`), or immutable `BE` mismatch when configured
//! - `signCount` clone regression whenever `received != 0 || stored != 0`
//!   (`received <= stored` rejected fail-closed; `(0, 0)` allowed for synced passkeys)
//! - Invalid signature encoding (ASN.1 DER tried first, 64-byte raw `r||s` fallback;
//!   preserves `p256` `NORMALIZE_S = false` high-S compatibility for third-party
//!   authenticators) or failed P-256 ECDSA verification over
//!   `authenticatorData || SHA-256(raw_clientDataJSON)`

use std::collections::HashSet;
use std::fmt;
use std::net::Ipv6Addr;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use serde::de::{self, Deserializer, IgnoredAny, MapAccess, Visitor};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;

/// Minimum length of WebAuthn `authenticatorData`:
/// 32-byte `rpIdHash` + 1-byte `flags` + 4-byte big-endian `signCount`.
pub const MIN_AUTHENTICATOR_DATA_LEN: usize = 37;

/// Authenticator data flag bit 0: User Present (`UP`). Mandatory per L3 §7.2.
pub const AUTH_DATA_FLAG_UP: u8 = 0x01;

/// Authenticator data flag bit 2: User Verified (`UV` — biometric / PIN).
pub const AUTH_DATA_FLAG_UV: u8 = 0x04;

/// Authenticator data flag bit 3: Backup Eligibility (`BE`).
pub const AUTH_DATA_FLAG_BE: u8 = 0x08;

/// Authenticator data flag bit 4: Backup State (`BS`).
pub const AUTH_DATA_FLAG_BS: u8 = 0x10;

/// Authenticator data flag bit 6: Attested Credential Data included (`AT`).
pub const AUTH_DATA_FLAG_AT: u8 = 0x40;

/// Authenticator data flag bit 7: Extension Data included (`ED`).
pub const AUTH_DATA_FLAG_ED: u8 = 0x80;

/// Errors returned during WebAuthn P-256 assertion signing or verification.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum WebAuthnError {
    #[error("invalid WebAuthn policy: {0}")]
    InvalidPolicy(String),
    #[error("invalid hex encoding: {0}")]
    InvalidHex(String),
    #[error("invalid P-256 SEC1 public key: {0}")]
    InvalidPublicKey(String),
    #[error("invalid P-256 signing key: {0}")]
    InvalidSigningKey(String),
    #[error("invalid authenticator_data length: {actual} bytes")]
    InvalidAuthenticatorDataLength { actual: usize },
    #[error("authenticator_data rpIdHash mismatch")]
    RpIdHashMismatch,
    #[error("authenticator_data missing User Presence (UP) flag")]
    UserPresenceNotSet,
    #[error("authenticator_data missing User Verification (UV) flag")]
    UserVerificationNotSet,
    #[error("authenticator_data has inconsistent backup flags (BS=1 while BE=0)")]
    InconsistentBackupFlags,
    #[error("authenticator_data backup eligibility (BE) mismatch: expected {expected}, got {actual}")]
    BackupEligibilityMismatch { expected: bool, actual: bool },
    #[error("authenticator_data signCount regression: received {received} <= stored {stored}")]
    SignCountRegression { stored: u32, received: u32 },
    #[error("invalid client_data_json: {0}")]
    InvalidClientDataJson(String),
    #[error("invalid client_data_json type: expected \"webauthn.get\", got \"{actual}\"")]
    InvalidClientDataType { actual: String },
    #[error("client_data_json challenge mismatch")]
    ChallengeMismatch,
    #[error("invalid origin: {0}")]
    InvalidOrigin(String),
    #[error("client_data_json origin not allowed: \"{actual}\"")]
    OriginMismatch { actual: String },
    #[error("client_data_json crossOrigin=true is rejected by policy")]
    CrossOriginNotAllowed,
    #[error("client_data_json topOrigin rejected by policy: {actual:?}")]
    TopOriginMismatch { actual: Option<String> },
    #[error("invalid ECDSA signature encoding: {0}")]
    InvalidSignatureEncoding(String),
    #[error("P-256 ECDSA signature verification failed")]
    SignatureVerificationFailed,
}

/// Strict RFC 6454 serialized `(scheme, host, port)` WebAuthn origin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedOrigin {
    pub scheme: String,
    pub host: String,
    pub port: u16,
}

impl ParsedOrigin {
    /// Parse a strict WebAuthn origin (`http` or `https` scheme, normalized
    /// host, explicit or default port). Rejects whitespace, control/non-ASCII
    /// bytes, userinfo (`@`), paths (`/`), queries (`?`), fragments (`#`),
    /// backslashes (`\`), invalid ports, and malformed host labels.
    pub fn parse(raw: &str) -> Result<Self, WebAuthnError> {
        if raw.is_empty() || raw.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
            return Err(WebAuthnError::InvalidOrigin(format!(
                "origin contains empty, whitespace, control, or non-ASCII bytes: {raw:?}"
            )));
        }

        let (scheme, authority) = raw.split_once("://").ok_or_else(|| {
            WebAuthnError::InvalidOrigin(format!("missing scheme separator in {raw:?}"))
        })?;

        let default_port = match scheme {
            "https" => 443u16,
            "http" => 80u16,
            _ => {
                return Err(WebAuthnError::InvalidOrigin(format!(
                    "unsupported origin scheme {scheme:?}"
                )));
            }
        };

        if authority.is_empty() {
            return Err(WebAuthnError::InvalidOrigin(format!(
                "missing host in {raw:?}"
            )));
        }
        if authority
            .bytes()
            .any(|b| matches!(b, b'/' | b'?' | b'#' | b'@' | b'\\'))
        {
            return Err(WebAuthnError::InvalidOrigin(format!(
                "origin must not contain userinfo, path, query, fragment, or backslash: {raw:?}"
            )));
        }

        if let Some(after_open) = authority.strip_prefix('[') {
            let (ip_str, rest) = after_open.split_once(']').ok_or_else(|| {
                WebAuthnError::InvalidOrigin(format!("unclosed IPv6 bracket in {raw:?}"))
            })?;
            let ipv6: Ipv6Addr = ip_str.parse().map_err(|_| {
                WebAuthnError::InvalidOrigin(format!("invalid IPv6 address in {raw:?}"))
            })?;
            let port = if rest.is_empty() {
                default_port
            } else if let Some(port_str) = rest.strip_prefix(':') {
                parse_origin_port(port_str, raw)?
            } else {
                return Err(WebAuthnError::InvalidOrigin(format!(
                    "unexpected suffix after IPv6 host in {raw:?}"
                )));
            };
            return Ok(Self {
                scheme: scheme.to_string(),
                host: format!("[{ipv6}]"),
                port,
            });
        }

        if authority.contains('[') || authority.contains(']') {
            return Err(WebAuthnError::InvalidOrigin(format!(
                "unexpected bracket in host: {raw:?}"
            )));
        }

        let (host_part, port) = match authority.split_once(':') {
            Some((h, p_str)) => {
                if p_str.contains(':') {
                    return Err(WebAuthnError::InvalidOrigin(format!(
                        "multiple colons in authority: {raw:?}"
                    )));
                }
                (h, parse_origin_port(p_str, raw)?)
            }
            None => (authority, default_port),
        };

        let host = normalize_and_validate_host(host_part, raw)?;
        Ok(Self {
            scheme: scheme.to_string(),
            host,
            port,
        })
    }
}

fn parse_origin_port(port_str: &str, raw: &str) -> Result<u16, WebAuthnError> {
    if port_str.is_empty()
        || port_str.starts_with('0')
        || !port_str.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(WebAuthnError::InvalidOrigin(format!(
            "invalid port {port_str:?} in {raw:?}"
        )));
    }
    let port: u16 = port_str.parse().map_err(|_| {
        WebAuthnError::InvalidOrigin(format!("port out of range {port_str:?} in {raw:?}"))
    })?;
    if port == 0 {
        return Err(WebAuthnError::InvalidOrigin(format!(
            "port 0 is invalid in {raw:?}"
        )));
    }
    Ok(port)
}

fn normalize_and_validate_host(host_part: &str, raw: &str) -> Result<String, WebAuthnError> {
    if host_part.is_empty() || host_part.len() > 253 {
        return Err(WebAuthnError::InvalidOrigin(format!(
            "invalid host length in {raw:?}"
        )));
    }
    if host_part.starts_with('.') || host_part.ends_with('.') || host_part.contains("..") {
        return Err(WebAuthnError::InvalidOrigin(format!(
            "invalid dot placement in host {raw:?}"
        )));
    }
    let lower = host_part.to_ascii_lowercase();
    for label in lower.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(WebAuthnError::InvalidOrigin(format!(
                "invalid host label in {raw:?}"
            )));
        }
        let bytes = label.as_bytes();
        if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
            return Err(WebAuthnError::InvalidOrigin(format!(
                "host label must start and end with ASCII alphanumeric in {raw:?}"
            )));
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        {
            return Err(WebAuthnError::InvalidOrigin(format!(
                "invalid host label character in {raw:?}"
            )));
        }
    }
    Ok(lower)
}

fn validate_rp_id(rp_id: &str) -> Result<String, WebAuthnError> {
    if rp_id.is_empty() || rp_id.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
        return Err(WebAuthnError::InvalidPolicy(
            "expected_rp_id must be a non-empty ASCII domain string".to_string(),
        ));
    }
    if rp_id != rp_id.to_ascii_lowercase() {
        return Err(WebAuthnError::InvalidPolicy(
            "expected_rp_id must be canonical lowercase ASCII".to_string(),
        ));
    }
    normalize_and_validate_host(rp_id, rp_id)
        .map_err(|e| WebAuthnError::InvalidPolicy(format!("invalid expected_rp_id: {e}")))
}

fn default_require_uv() -> bool {
    true
}

/// Relying Party policy governing W3C WebAuthn Level 3 (§7.2) verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebAuthnPolicy {
    /// Expected Relying Party ID (canonical lowercase domain, e.g. `"localhost"`, `"qadar.local"`).
    pub expected_rp_id: String,
    /// Exact allowlist of serialized origins (e.g. `["https://qadar.local"]`).
    #[serde(default)]
    pub expected_origins: Vec<String>,
    /// Allow HTTPS (`:443`) subdomain origins matching `*.{expected_rp_id}` on a label boundary.
    #[serde(default)]
    pub allow_subdomains: bool,
    /// Require User Verification (`UV`, bit `0x04`). Defaults to `true` (fail-closed).
    #[serde(default = "default_require_uv")]
    pub require_uv: bool,
    /// Allow `clientDataJSON.crossOrigin == true`. Defaults to `false`.
    #[serde(default)]
    pub allow_cross_origin: bool,
    /// Explicit allowlist of `topOrigin` values required when `allow_cross_origin == true`.
    #[serde(default)]
    pub expected_top_origins: Vec<String>,
    /// Previously stored `signCount` for fail-closed clone detection (`None` treated as `0`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stored_sign_count: Option<u32>,
    /// Optional stored immutable `backupEligible` (`BE`) flag to verify against `authenticatorData`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_backup_eligible: Option<bool>,
}

impl WebAuthnPolicy {
    /// Construct a fail-closed [`WebAuthnPolicy`] with secure defaults:
    /// `require_uv = true`, `allow_subdomains = false`, `allow_cross_origin = false`,
    /// `expected_top_origins = []`, `stored_sign_count = None`, `expected_backup_eligible = None`.
    pub fn new(expected_rp_id: impl Into<String>, expected_origins: Vec<String>) -> Self {
        Self {
            expected_rp_id: expected_rp_id.into(),
            expected_origins,
            allow_subdomains: false,
            require_uv: true,
            allow_cross_origin: false,
            expected_top_origins: Vec::new(),
            stored_sign_count: None,
            expected_backup_eligible: None,
        }
    }
}

/// Typestate proof object constructed **solely** inside the `Ok(())` branch of
/// [`verify_webauthn_assertion`] after every W3C WebAuthn Level 3 §7.2 and
/// P-256 ECDSA check succeeds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedWebAuthnAssertion {
    sign_count: u32,
    flags: u8,
    backup_eligible: bool,
    backup_state: bool,
    rp_id_hash: [u8; 32],
}

impl VerifiedWebAuthnAssertion {
    /// Verified big-endian 32-bit `signCount` from `authenticatorData[33..37]`.
    pub const fn sign_count(&self) -> u32 {
        self.sign_count
    }

    /// Raw `flags` byte from `authenticatorData[32]`.
    pub const fn flags(&self) -> u8 {
        self.flags
    }

    /// Verified Backup Eligibility (`BE`, bit `0x08`).
    pub const fn backup_eligible(&self) -> bool {
        self.backup_eligible
    }

    /// Verified Backup State (`BS`, bit `0x10`).
    pub const fn backup_state(&self) -> bool {
        self.backup_state
    }

    /// Verified 32-byte `rpIdHash` from `authenticatorData[0..32]`.
    pub const fn rp_id_hash(&self) -> &[u8; 32] {
        &self.rp_id_hash
    }
}

/// WebAuthn `AuthenticatorAssertionResponse` payload carried inside a
/// `webauthn-es256` [`crate::attestation::SignedAttestation`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebAuthnAssertion {
    /// Hex-encoded raw `authenticatorData` bytes (`>= 37` bytes).
    pub authenticator_data_hex: String,
    /// Exact UTF-8 `clientDataJSON` string signed by the authenticator.
    pub client_data_json: String,
    /// Hex-encoded ECDSA P-256 signature (ASN.1 DER tried first, 64-byte raw `r||s` fallback).
    pub signature_hex: String,
}

#[derive(Debug)]
struct CollectedClientData {
    typ: String,
    challenge: String,
    origin: String,
    cross_origin: Option<bool>,
    top_origin: Option<String>,
}

impl<'de> Deserialize<'de> for CollectedClientData {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct CollectedClientDataVisitor;

        impl<'de> Visitor<'de> for CollectedClientDataVisitor {
            type Value = CollectedClientData;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a WebAuthn CollectedClientData JSON object")
            }

            fn visit_map<M>(self, mut map: M) -> Result<Self::Value, M::Error>
            where
                M: MapAccess<'de>,
            {
                let mut seen = HashSet::new();
                let mut typ: Option<String> = None;
                let mut challenge: Option<String> = None;
                let mut origin: Option<String> = None;
                let mut cross_origin: Option<bool> = None;
                let mut top_origin: Option<String> = None;

                while let Some(key) = map.next_key::<String>()? {
                    if !seen.insert(key.clone()) {
                        return Err(de::Error::custom(format!(
                            "duplicate key in clientDataJSON: {key}"
                        )));
                    }
                    match key.as_str() {
                        "type" => typ = Some(map.next_value()?),
                        "challenge" => challenge = Some(map.next_value()?),
                        "origin" => origin = Some(map.next_value()?),
                        "crossOrigin" => cross_origin = map.next_value()?,
                        "topOrigin" => top_origin = map.next_value()?,
                        _ => {
                            let _ = map.next_value::<IgnoredAny>()?;
                        }
                    }
                }

                let typ = typ.ok_or_else(|| de::Error::missing_field("type"))?;
                let challenge = challenge.ok_or_else(|| de::Error::missing_field("challenge"))?;
                let origin = origin.ok_or_else(|| de::Error::missing_field("origin"))?;

                Ok(CollectedClientData {
                    typ,
                    challenge,
                    origin,
                    cross_origin,
                    top_origin,
                })
            }
        }

        deserializer.deserialize_map(CollectedClientDataVisitor)
    }
}

/// Compute the WebAuthn challenge bound to canonical attestation payload bytes:
/// unpadded base64url of `SHA-256(canonical_payload_bytes)`.
pub fn payload_challenge_b64url(canonical_payload_bytes: &[u8]) -> String {
    let digest = Sha256::digest(canonical_payload_bytes);
    URL_SAFE_NO_PAD.encode(digest)
}

/// Verify a WebAuthn P-256 (ES256) hardware passkey assertion against a strict
/// [`WebAuthnPolicy`] per W3C WebAuthn Level 3 (§7.2).
///
/// Returns [`VerifiedWebAuthnAssertion`] constructed **solely** inside the
/// `Ok(())` branch after every policy, flag, counter, and P-256 ECDSA check passes.
pub fn verify_webauthn_assertion(
    assertion: &WebAuthnAssertion,
    pubkey_sec1_hex: &str,
    expected_challenge_b64url: &str,
    policy: &WebAuthnPolicy,
) -> Result<VerifiedWebAuthnAssertion, WebAuthnError> {
    // 0. Validate Relying Party policy fail-closed.
    let rp_id = validate_rp_id(&policy.expected_rp_id)?;
    if policy.expected_origins.is_empty() && !policy.allow_subdomains {
        return Err(WebAuthnError::InvalidPolicy(
            "expected_origins must be non-empty unless allow_subdomains is true".to_string(),
        ));
    }
    let mut allowed_origins = Vec::with_capacity(policy.expected_origins.len());
    for raw_origin in &policy.expected_origins {
        let parsed = ParsedOrigin::parse(raw_origin)
            .map_err(|e| WebAuthnError::InvalidPolicy(format!("invalid expected_origins entry: {e}")))?;
        allowed_origins.push(parsed);
    }
    let mut allowed_top_origins = Vec::with_capacity(policy.expected_top_origins.len());
    for raw_top in &policy.expected_top_origins {
        let parsed = ParsedOrigin::parse(raw_top).map_err(|e| {
            WebAuthnError::InvalidPolicy(format!("invalid expected_top_origins entry: {e}"))
        })?;
        allowed_top_origins.push(parsed);
    }
    if policy.allow_cross_origin && allowed_top_origins.is_empty() {
        return Err(WebAuthnError::InvalidPolicy(
            "expected_top_origins must be non-empty when allow_cross_origin is true".to_string(),
        ));
    }

    if expected_challenge_b64url.is_empty() {
        return Err(WebAuthnError::ChallengeMismatch);
    }

    // 1. Parse clientDataJSON strictly (rejecting duplicate keys while keeping
    //    raw bytes untouched for SHA-256 and ignoring unknown extension fields).
    let client_data: CollectedClientData = serde_json::from_str(&assertion.client_data_json)
        .map_err(|e| WebAuthnError::InvalidClientDataJson(e.to_string()))?;

    if client_data.typ != "webauthn.get" {
        return Err(WebAuthnError::InvalidClientDataType {
            actual: client_data.typ,
        });
    }

    // Constant-time challenge comparison (subtle::ConstantTimeEq).
    if !bool::from(
        client_data
            .challenge
            .as_bytes()
            .ct_eq(expected_challenge_b64url.as_bytes()),
    ) {
        return Err(WebAuthnError::ChallengeMismatch);
    }

    // Strict (scheme, host, port) origin check with label-boundary subdomain support.
    let parsed_origin = ParsedOrigin::parse(&client_data.origin)?;
    let exact_origin_match = allowed_origins.contains(&parsed_origin);
    let subdomain_suffix = format!(".{rp_id}");
    let subdomain_match = policy.allow_subdomains
        && parsed_origin.scheme == "https"
        && parsed_origin.port == 443
        && (parsed_origin.host == rp_id || parsed_origin.host.ends_with(&subdomain_suffix));
    if !exact_origin_match && !subdomain_match {
        return Err(WebAuthnError::OriginMismatch {
            actual: client_data.origin,
        });
    }

    // crossOrigin and topOrigin enforcement (default-reject).
    let is_cross_origin = client_data.cross_origin.unwrap_or(false);
    if is_cross_origin {
        if !policy.allow_cross_origin {
            return Err(WebAuthnError::CrossOriginNotAllowed);
        }
        match client_data.top_origin {
            Some(ref raw_top) => {
                let parsed_top = ParsedOrigin::parse(raw_top)?;
                if !allowed_top_origins.contains(&parsed_top) {
                    return Err(WebAuthnError::TopOriginMismatch {
                        actual: Some(raw_top.clone()),
                    });
                }
            }
            None => {
                return Err(WebAuthnError::TopOriginMismatch { actual: None });
            }
        }
    } else if let Some(raw_top) = client_data.top_origin {
        return Err(WebAuthnError::TopOriginMismatch {
            actual: Some(raw_top),
        });
    }

    // 2. Decode authenticatorData and enforce L3 §6.1 / §7.2 layout, rpIdHash,
    //    and UP/UV/BE/BS flags.
    let auth_data = hex::decode(assertion.authenticator_data_hex.trim())
        .map_err(|e| WebAuthnError::InvalidHex(e.to_string()))?;
    if auth_data.len() < MIN_AUTHENTICATOR_DATA_LEN {
        return Err(WebAuthnError::InvalidAuthenticatorDataLength {
            actual: auth_data.len(),
        });
    }

    let flags = auth_data[32];
    let up = (flags & AUTH_DATA_FLAG_UP) != 0;
    let uv = (flags & AUTH_DATA_FLAG_UV) != 0;
    let be = (flags & AUTH_DATA_FLAG_BE) != 0;
    let bs = (flags & AUTH_DATA_FLAG_BS) != 0;
    let at = (flags & AUTH_DATA_FLAG_AT) != 0;
    let ed = (flags & AUTH_DATA_FLAG_ED) != 0;

    if !at && !ed && auth_data.len() != MIN_AUTHENTICATOR_DATA_LEN {
        return Err(WebAuthnError::InvalidAuthenticatorDataLength {
            actual: auth_data.len(),
        });
    }

    // Constant-time rpIdHash verification (subtle::ConstantTimeEq).
    let expected_rp_id_hash = Sha256::digest(rp_id.as_bytes());
    let mut rp_id_hash = [0u8; 32];
    rp_id_hash.copy_from_slice(&auth_data[..32]);
    if !bool::from(rp_id_hash.as_slice().ct_eq(expected_rp_id_hash.as_slice())) {
        return Err(WebAuthnError::RpIdHashMismatch);
    }

    if !up {
        return Err(WebAuthnError::UserPresenceNotSet);
    }
    if policy.require_uv && !uv {
        return Err(WebAuthnError::UserVerificationNotSet);
    }
    if bs && !be {
        return Err(WebAuthnError::InconsistentBackupFlags);
    }
    if let Some(expected_be) = policy
        .expected_backup_eligible
        .filter(|&expected| expected != be)
    {
        return Err(WebAuthnError::BackupEligibilityMismatch {
            expected: expected_be,
            actual: be,
        });
    }

    // 3. Parse SEC1 P-256 public key (on-curve validation via p256).
    let pub_bytes = hex::decode(pubkey_sec1_hex.trim())
        .map_err(|e| WebAuthnError::InvalidHex(e.to_string()))?;
    let verifying_key = VerifyingKey::from_sec1_bytes(&pub_bytes)
        .map_err(|e| WebAuthnError::InvalidPublicKey(e.to_string()))?;

    // 4. Parse ECDSA signature: ASN.1 DER first, 64-byte raw r||s fallback.
    //    Preserves p256 NORMALIZE_S = false acceptance of valid high-S signatures.
    let sig_bytes = hex::decode(assertion.signature_hex.trim())
        .map_err(|e| WebAuthnError::InvalidHex(e.to_string()))?;
    let signature = parse_p256_signature(&sig_bytes)?;

    // 5. Verify P-256 ECDSA over `authenticatorData || SHA-256(raw_clientDataJSON)` (§7.2 step 20).
    let client_data_hash = Sha256::digest(assertion.client_data_json.as_bytes());
    let mut signed_data = Vec::with_capacity(auth_data.len() + client_data_hash.len());
    signed_data.extend_from_slice(&auth_data);
    signed_data.extend_from_slice(&client_data_hash);

    verifying_key
        .verify(&signed_data, &signature)
        .map_err(|_| WebAuthnError::SignatureVerificationFailed)?;

    // 6. Post-verification signCount clone check (§7.2 step 21): MUST run strictly
    //    after signature verification so unauthenticated forged assertions cannot
    //    probe `stored_sign_count`. Guard uses `||` (NEVER `&&`).
    let sign_count = u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]);
    let stored_sign_count = policy.stored_sign_count.unwrap_or(0);
    if (sign_count != 0 || stored_sign_count != 0) && sign_count <= stored_sign_count {
        return Err(WebAuthnError::SignCountRegression {
            stored: stored_sign_count,
            received: sign_count,
        });
    }

    Ok(VerifiedWebAuthnAssertion {
        sign_count,
        flags,
        backup_eligible: be,
        backup_state: bs,
        rp_id_hash,
    })
}

/// Attempt ASN.1 DER decoding first (standard W3C WebAuthn L3 §6.5.5 wire format),
/// falling back to 64-byte raw `r||s` only if DER decoding fails and length == 64.
fn parse_p256_signature(sig_bytes: &[u8]) -> Result<Signature, WebAuthnError> {
    Signature::from_der(sig_bytes).or_else(|der_err| {
        if sig_bytes.len() == 64 {
            Signature::from_slice(sig_bytes)
                .map_err(|slice_err| WebAuthnError::InvalidSignatureEncoding(slice_err.to_string()))
        } else {
            Err(WebAuthnError::InvalidSignatureEncoding(der_err.to_string()))
        }
    })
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
    let client_data_json = serde_json::json!({
        "type": "webauthn.get",
        "challenge": challenge_b64url,
        "origin": origin,
        "crossOrigin": false,
    })
    .to_string();

    sign_webauthn_assertion_with_raw_client_data(
        secret_key_hex,
        rp_id,
        &client_data_json,
        flags,
        sign_count,
        &[],
        der_encoded,
    )
}

/// Build and sign a WebAuthn P-256 assertion with custom raw `clientDataJSON`
/// and optional trailing `authenticatorData` bytes (e.g. for AT/ED tests).
pub fn sign_webauthn_assertion_with_raw_client_data(
    secret_key_hex: &str,
    rp_id: &str,
    client_data_json: &str,
    flags: u8,
    sign_count: u32,
    trailing_auth_data: &[u8],
    der_encoded: bool,
) -> Result<WebAuthnAssertion, WebAuthnError> {
    let raw = hex::decode(secret_key_hex.trim())
        .map_err(|e| WebAuthnError::InvalidHex(e.to_string()))?;
    let signing_key = SigningKey::from_slice(&raw)
        .map_err(|e| WebAuthnError::InvalidSigningKey(e.to_string()))?;

    let rp_id_hash = Sha256::digest(rp_id.as_bytes());
    let mut auth_data = Vec::with_capacity(MIN_AUTHENTICATOR_DATA_LEN + trailing_auth_data.len());
    auth_data.extend_from_slice(&rp_id_hash);
    auth_data.push(flags);
    auth_data.extend_from_slice(&sign_count.to_be_bytes());
    auth_data.extend_from_slice(trailing_auth_data);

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
        client_data_json: client_data_json.to_string(),
        signature_hex,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic 32-byte P-256 test scalars (NEVER use in production).
    const TEST_SK_1: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const TEST_SK_2: &str = "2222222222222222222222222222222222222222222222222222222222222222";

    /// NIST P-256 curve order `n` and `n >> 1` (big-endian).
    const P256_ORDER_N: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63,
        0x25, 0x51,
    ];
    const P256_HALF_ORDER: [u8; 32] = [
        0x7f, 0xff, 0xff, 0xff, 0x80, 0x00, 0x00, 0x00, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xde, 0x73, 0x7d, 0x56, 0xd3, 0x8b, 0xcf, 0x42, 0x79, 0xdc, 0xe5, 0x61, 0x7e, 0x31,
        0x92, 0xa8,
    ];

    fn default_policy() -> WebAuthnPolicy {
        WebAuthnPolicy::new("qadar.local", vec!["https://qadar.local".to_string()])
    }

    fn sub_be32(a: [u8; 32], b: [u8; 32]) -> [u8; 32] {
        let mut out = [0u8; 32];
        let mut borrow: u16 = 0;
        let mut i = 32;
        while i > 0 {
            i -= 1;
            let ai = a[i] as u16;
            let bi = b[i] as u16 + borrow;
            if ai >= bi {
                out[i] = (ai - bi) as u8;
                borrow = 0;
            } else {
                out[i] = (256 + ai - bi) as u8;
                borrow = 1;
            }
        }
        assert_eq!(borrow, 0);
        out
    }

    #[test]
    fn payload_challenge_is_unpadded_base64url_sha256() {
        let challenge = payload_challenge_b64url(b"{\"entity_key\":\"payments\"}");
        assert_eq!(challenge.len(), 43);
        assert!(!challenge.contains('='));
        assert!(!challenge.contains('+'));
        assert!(!challenge.contains('/'));
    }

    #[test]
    fn parsed_origin_enforces_exact_scheme_host_port() {
        assert_eq!(
            ParsedOrigin::parse("https://qadar.local").unwrap(),
            ParsedOrigin::parse("https://qadar.local:443").unwrap()
        );
        assert_eq!(
            ParsedOrigin::parse("http://localhost").unwrap(),
            ParsedOrigin::parse("http://localhost:80").unwrap()
        );
        assert_ne!(
            ParsedOrigin::parse("https://qadar.local").unwrap(),
            ParsedOrigin::parse("https://qadar.local:9443").unwrap()
        );
        assert_ne!(
            ParsedOrigin::parse("https://qadar.local:443").unwrap(),
            ParsedOrigin::parse("http://qadar.local:443").unwrap()
        );
        assert_eq!(
            ParsedOrigin::parse("http://[::1]:8080").unwrap(),
            ParsedOrigin {
                scheme: "http".to_string(),
                host: "[::1]".to_string(),
                port: 8080,
            }
        );

        for bad in [
            "",
            "qadar.local",
            "ftp://qadar.local",
            "HTTPS://qadar.local",
            "https://user@qadar.local",
            "https://qadar.local/path",
            "https://qadar.local?q=1",
            "https://qadar.local#frag",
            "https://qadar.local\\evil",
            "https://qadar.local:0",
            "https://qadar.local:0443",
            "https://qadar.local:99999",
            "https://.qadar.local",
            "https://qadar..local",
            "https://-bad.local",
            " https://qadar.local",
        ] {
            assert!(
                matches!(ParsedOrigin::parse(bad), Err(WebAuthnError::InvalidOrigin(_))),
                "expected InvalidOrigin for {bad:?}"
            );
        }
    }

    #[test]
    fn verify_valid_der_raw_compressed_and_high_s_assertions() {
        let pk_hex = p256_pubkey_sec1_hex_from_secret(TEST_SK_1).expect("pubkey");
        let challenge = payload_challenge_b64url(b"canonical-payload-bytes");
        let policy = default_policy();

        // 1. ASN.1 DER signature (standard WebAuthn L3 §6.5.5 format).
        let der_assertion = sign_webauthn_assertion(
            TEST_SK_1,
            "qadar.local",
            "https://qadar.local",
            &challenge,
            AUTH_DATA_FLAG_UP | AUTH_DATA_FLAG_UV | AUTH_DATA_FLAG_BE | AUTH_DATA_FLAG_BS,
            1,
            true,
        )
        .expect("sign der");
        let verified = verify_webauthn_assertion(&der_assertion, &pk_hex, &challenge, &policy)
            .expect("valid der");
        assert_eq!(verified.sign_count(), 1);
        assert!(verified.backup_eligible());
        assert!(verified.backup_state());
        assert_eq!(
            verified.rp_id_hash(),
            Sha256::digest(b"qadar.local").as_slice()
        );

        // 2. 64-byte raw r||s signature fallback.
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
        assert!(verify_webauthn_assertion(&raw_assertion, &pk_hex, &challenge, &policy).is_ok());

        // 3. Compressed 33-byte SEC1 public key.
        let sk_bytes = hex::decode(TEST_SK_1).unwrap();
        let sk = SigningKey::from_slice(&sk_bytes).unwrap();
        let compressed_pk_hex = hex::encode(sk.verifying_key().to_encoded_point(true).as_bytes());
        assert_eq!(compressed_pk_hex.len(), 66);
        assert!(
            verify_webauthn_assertion(&der_assertion, &compressed_pk_hex, &challenge, &policy)
                .is_ok()
        );

        // 4. High-S ECDSA signature compatibility (p256 NORMALIZE_S = false).
        let sig_bytes = hex::decode(&raw_assertion.signature_hex).unwrap();
        let mut r_bytes = [0u8; 32];
        let mut s_bytes = [0u8; 32];
        r_bytes.copy_from_slice(&sig_bytes[..32]);
        s_bytes.copy_from_slice(&sig_bytes[32..64]);
        let high_s_bytes = if s_bytes > P256_HALF_ORDER {
            s_bytes
        } else {
            sub_be32(P256_ORDER_N, s_bytes)
        };
        assert!(high_s_bytes > P256_HALF_ORDER);
        let mut high_s_raw = [0u8; 64];
        high_s_raw[..32].copy_from_slice(&r_bytes);
        high_s_raw[32..64].copy_from_slice(&high_s_bytes);
        let high_s_sig = Signature::from_slice(&high_s_raw).expect("valid high-s");
        let mut high_s_assertion = raw_assertion;
        high_s_assertion.signature_hex = hex::encode(high_s_sig.to_der().as_bytes());
        assert!(
            verify_webauthn_assertion(&high_s_assertion, &pk_hex, &challenge, &policy).is_ok(),
            "third-party high-S WebAuthn DER signature must be accepted"
        );
    }

    #[test]
    fn raw_client_data_json_preserved_unknown_keys_ignored_duplicate_keys_rejected() {
        let pk_hex = p256_pubkey_sec1_hex_from_secret(TEST_SK_1).expect("pubkey");
        let challenge = payload_challenge_b64url(b"raw-client-data");
        let policy = default_policy();

        // Non-canonical whitespace + unknown browser extension field MUST succeed
        // because raw bytes are hashed without re-serialization.
        let raw_cd = format!(
            "{{\"type\" : \"webauthn.get\" , \"challenge\" : \"{challenge}\", \
             \"origin\" : \"https://qadar.local\", \"other_keys_can_be_added_here\": {{\"v\": 1}}}}"
        );
        let ok_assertion = sign_webauthn_assertion_with_raw_client_data(
            TEST_SK_1,
            "qadar.local",
            &raw_cd,
            AUTH_DATA_FLAG_UP | AUTH_DATA_FLAG_UV,
            1,
            &[],
            true,
        )
        .expect("sign");
        assert!(verify_webauthn_assertion(&ok_assertion, &pk_hex, &challenge, &policy).is_ok());

        // Duplicate key in clientDataJSON MUST be rejected fail-closed!
        let dup_cd = format!(
            "{{\"type\":\"webauthn.get\",\"challenge\":\"wrong\",\"challenge\":\"{challenge}\",\
             \"origin\":\"https://qadar.local\"}}"
        );
        let dup_assertion = sign_webauthn_assertion_with_raw_client_data(
            TEST_SK_1,
            "qadar.local",
            &dup_cd,
            AUTH_DATA_FLAG_UP | AUTH_DATA_FLAG_UV,
            1,
            &[],
            true,
        )
        .expect("sign dup");
        assert!(matches!(
            verify_webauthn_assertion(&dup_assertion, &pk_hex, &challenge, &policy),
            Err(WebAuthnError::InvalidClientDataJson(msg)) if msg.contains("duplicate key")
        ));
    }

    #[test]
    fn origin_port_scheme_subdomain_and_cross_origin_checks() {
        let pk_hex = p256_pubkey_sec1_hex_from_secret(TEST_SK_1).expect("pubkey");
        let challenge = payload_challenge_b64url(b"origin-checks");

        // Wrong port :9443 rejected against :443 allowlist.
        let policy = WebAuthnPolicy::new("crab.example", vec!["https://crab.example".to_string()]);
        let bad_port = sign_webauthn_assertion(
            TEST_SK_1,
            "crab.example",
            "https://crab.example:9443",
            &challenge,
            AUTH_DATA_FLAG_UP | AUTH_DATA_FLAG_UV,
            1,
            true,
        )
        .unwrap();
        assert!(matches!(
            verify_webauthn_assertion(&bad_port, &pk_hex, &challenge, &policy),
            Err(WebAuthnError::OriginMismatch { .. })
        ));

        // Wrong scheme http:// rejected against https:// allowlist.
        let bad_scheme = sign_webauthn_assertion(
            TEST_SK_1,
            "crab.example",
            "http://crab.example",
            &challenge,
            AUTH_DATA_FLAG_UP | AUTH_DATA_FLAG_UV,
            1,
            true,
        )
        .unwrap();
        assert!(matches!(
            verify_webauthn_assertion(&bad_scheme, &pk_hex, &challenge, &policy),
            Err(WebAuthnError::OriginMismatch { .. })
        ));

        // Subdomain suffix spoof hermit-crab.example MUST be rejected even when allow_subdomains = true!
        let mut sub_policy = policy.clone();
        sub_policy.allow_subdomains = true;
        let spoof_sub = sign_webauthn_assertion(
            TEST_SK_1,
            "crab.example",
            "https://hermit-crab.example",
            &challenge,
            AUTH_DATA_FLAG_UP | AUTH_DATA_FLAG_UV,
            1,
            true,
        )
        .unwrap();
        assert!(matches!(
            verify_webauthn_assertion(&spoof_sub, &pk_hex, &challenge, &sub_policy),
            Err(WebAuthnError::OriginMismatch { .. })
        ));

        // Legitimate label-boundary subdomain app.crab.example over https:443 accepted.
        let good_sub = sign_webauthn_assertion(
            TEST_SK_1,
            "crab.example",
            "https://app.crab.example",
            &challenge,
            AUTH_DATA_FLAG_UP | AUTH_DATA_FLAG_UV,
            1,
            true,
        )
        .unwrap();
        assert!(verify_webauthn_assertion(&good_sub, &pk_hex, &challenge, &sub_policy).is_ok());

        // crossOrigin: true rejected by default.
        let cross_cd = serde_json::json!({
            "type": "webauthn.get",
            "challenge": challenge,
            "origin": "https://crab.example",
            "crossOrigin": true,
            "topOrigin": "https://embedder.example"
        })
        .to_string();
        let cross_assertion = sign_webauthn_assertion_with_raw_client_data(
            TEST_SK_1,
            "crab.example",
            &cross_cd,
            AUTH_DATA_FLAG_UP | AUTH_DATA_FLAG_UV,
            1,
            &[],
            true,
        )
        .unwrap();
        assert_eq!(
            verify_webauthn_assertion(&cross_assertion, &pk_hex, &challenge, &policy),
            Err(WebAuthnError::CrossOriginNotAllowed)
        );

        // crossOrigin: true succeeds ONLY when explicitly allowed with matching topOrigin.
        let mut cross_policy = policy.clone();
        cross_policy.allow_cross_origin = true;
        cross_policy.expected_top_origins = vec!["https://embedder.example".to_string()];
        assert!(verify_webauthn_assertion(&cross_assertion, &pk_hex, &challenge, &cross_policy).is_ok());

        // Unexpected topOrigin rejected even when crossOrigin == false.
        let unexpected_top_cd = serde_json::json!({
            "type": "webauthn.get",
            "challenge": challenge,
            "origin": "https://crab.example",
            "crossOrigin": false,
            "topOrigin": "https://evil.example"
        })
        .to_string();
        let unexpected_top = sign_webauthn_assertion_with_raw_client_data(
            TEST_SK_1,
            "crab.example",
            &unexpected_top_cd,
            AUTH_DATA_FLAG_UP | AUTH_DATA_FLAG_UV,
            1,
            &[],
            true,
        )
        .unwrap();
        assert!(matches!(
            verify_webauthn_assertion(&unexpected_top, &pk_hex, &challenge, &policy),
            Err(WebAuthnError::TopOriginMismatch { .. })
        ));
    }

    #[test]
    fn rpid_hash_flags_backup_length_signcount_and_bitflip_negatives() {
        let pk_hex = p256_pubkey_sec1_hex_from_secret(TEST_SK_1).expect("pubkey");
        let pk2_hex = p256_pubkey_sec1_hex_from_secret(TEST_SK_2).expect("pubkey2");
        let challenge = payload_challenge_b64url(b"authdata-negatives");
        let policy = default_policy();

        // 1. rpIdHash mismatch.
        let wrong_rp = sign_webauthn_assertion(
            TEST_SK_1,
            "evil.local",
            "https://qadar.local",
            &challenge,
            AUTH_DATA_FLAG_UP | AUTH_DATA_FLAG_UV,
            1,
            true,
        )
        .unwrap();
        assert_eq!(
            verify_webauthn_assertion(&wrong_rp, &pk_hex, &challenge, &policy),
            Err(WebAuthnError::RpIdHashMismatch)
        );

        // 2. flags = 0x00 (missing UP).
        let no_flags = sign_webauthn_assertion(
            TEST_SK_1,
            "qadar.local",
            "https://qadar.local",
            &challenge,
            0x00,
            1,
            true,
        )
        .unwrap();
        let mut no_uv_policy = policy.clone();
        no_uv_policy.require_uv = false;
        assert_eq!(
            verify_webauthn_assertion(&no_flags, &pk_hex, &challenge, &no_uv_policy),
            Err(WebAuthnError::UserPresenceNotSet)
        );

        // 3. Missing UV when require_uv == true.
        let up_only = sign_webauthn_assertion(
            TEST_SK_1,
            "qadar.local",
            "https://qadar.local",
            &challenge,
            AUTH_DATA_FLAG_UP,
            1,
            true,
        )
        .unwrap();
        assert_eq!(
            verify_webauthn_assertion(&up_only, &pk_hex, &challenge, &policy),
            Err(WebAuthnError::UserVerificationNotSet)
        );
        assert!(verify_webauthn_assertion(&up_only, &pk_hex, &challenge, &no_uv_policy).is_ok());

        // 4. Inconsistent backup flags: BS=1 && BE=0 MUST fail closed.
        let bad_backup = sign_webauthn_assertion(
            TEST_SK_1,
            "qadar.local",
            "https://qadar.local",
            &challenge,
            AUTH_DATA_FLAG_UP | AUTH_DATA_FLAG_UV | AUTH_DATA_FLAG_BS,
            1,
            true,
        )
        .unwrap();
        assert_eq!(
            verify_webauthn_assertion(&bad_backup, &pk_hex, &challenge, &policy),
            Err(WebAuthnError::InconsistentBackupFlags)
        );

        // 5. Immutable backupEligible policy mismatch.
        let mut be_policy = policy.clone();
        be_policy.expected_backup_eligible = Some(true);
        let be_false = sign_webauthn_assertion(
            TEST_SK_1,
            "qadar.local",
            "https://qadar.local",
            &challenge,
            AUTH_DATA_FLAG_UP | AUTH_DATA_FLAG_UV,
            1,
            true,
        )
        .unwrap();
        assert_eq!(
            verify_webauthn_assertion(&be_false, &pk_hex, &challenge, &be_policy),
            Err(WebAuthnError::BackupEligibilityMismatch {
                expected: true,
                actual: false
            })
        );

        // 6. Trailing authenticatorData bytes rejected when AT == 0 && ED == 0.
        let raw_cd = serde_json::json!({
            "type": "webauthn.get",
            "challenge": challenge,
            "origin": "https://qadar.local",
            "crossOrigin": false
        })
        .to_string();
        let trailing = sign_webauthn_assertion_with_raw_client_data(
            TEST_SK_1,
            "qadar.local",
            &raw_cd,
            AUTH_DATA_FLAG_UP | AUTH_DATA_FLAG_UV,
            1,
            &[0xaa, 0xbb],
            true,
        )
        .unwrap();
        assert_eq!(
            verify_webauthn_assertion(&trailing, &pk_hex, &challenge, &policy),
            Err(WebAuthnError::InvalidAuthenticatorDataLength { actual: 39 })
        );

        // Trailing bytes allowed when ED (0x80) is set.
        let trailing_ed = sign_webauthn_assertion_with_raw_client_data(
            TEST_SK_1,
            "qadar.local",
            &raw_cd,
            AUTH_DATA_FLAG_UP | AUTH_DATA_FLAG_UV | AUTH_DATA_FLAG_ED,
            1,
            &[0xa0],
            true,
        )
        .unwrap();
        assert!(verify_webauthn_assertion(&trailing_ed, &pk_hex, &challenge, &policy).is_ok());

        // 7. signCount clone detection: stored=5, received=0 MUST reject (|| guard!),
        //    stored=5, received=5 MUST reject, stored=5, received=6 MUST accept,
        //    stored=0, received=0 MUST accept (synced passkey).
        let sc0 = sign_webauthn_assertion(
            TEST_SK_1,
            "qadar.local",
            "https://qadar.local",
            &challenge,
            AUTH_DATA_FLAG_UP | AUTH_DATA_FLAG_UV,
            0,
            true,
        )
        .unwrap();
        let mut sc0_policy = policy.clone();
        sc0_policy.stored_sign_count = Some(0);
        assert!(verify_webauthn_assertion(&sc0, &pk_hex, &challenge, &sc0_policy).is_ok());

        let mut sc5_policy = policy.clone();
        sc5_policy.stored_sign_count = Some(5);
        assert_eq!(
            verify_webauthn_assertion(&sc0, &pk_hex, &challenge, &sc5_policy),
            Err(WebAuthnError::SignCountRegression {
                stored: 5,
                received: 0
            })
        );
        let sc5 = sign_webauthn_assertion(
            TEST_SK_1,
            "qadar.local",
            "https://qadar.local",
            &challenge,
            AUTH_DATA_FLAG_UP | AUTH_DATA_FLAG_UV,
            5,
            true,
        )
        .unwrap();
        assert_eq!(
            verify_webauthn_assertion(&sc5, &pk_hex, &challenge, &sc5_policy),
            Err(WebAuthnError::SignCountRegression {
                stored: 5,
                received: 5
            })
        );
        let sc6 = sign_webauthn_assertion(
            TEST_SK_1,
            "qadar.local",
            "https://qadar.local",
            &challenge,
            AUTH_DATA_FLAG_UP | AUTH_DATA_FLAG_UV,
            6,
            true,
        )
        .unwrap();
        assert!(verify_webauthn_assertion(&sc6, &pk_hex, &challenge, &sc5_policy).is_ok());

        // 8. 1-bit signature flip and wrong key rejected, AND forged assertion with
        //    regressing signCount MUST return SignatureVerificationFailed (step 20
        //    before step 21 — no unauthenticated stored_sign_count oracle).
        let mut flipped = sc6.clone();
        let mut sig_bytes = hex::decode(&flipped.signature_hex).unwrap();
        let last = sig_bytes.len() - 1;
        sig_bytes[last] ^= 0x01;
        flipped.signature_hex = hex::encode(sig_bytes);
        assert!(verify_webauthn_assertion(&flipped, &pk_hex, &challenge, &policy).is_err());

        assert_eq!(
            verify_webauthn_assertion(&sc0, &pk2_hex, &challenge, &sc5_policy),
            Err(WebAuthnError::SignatureVerificationFailed)
        );

        assert_eq!(
            verify_webauthn_assertion(&sc6, &pk2_hex, &challenge, &policy),
            Err(WebAuthnError::SignatureVerificationFailed)
        );

        // 8b. Unknown JSON policy fields (e.g. camelCase typos) MUST fail closed.
        let bad_policy_json = r#"{
            "expected_rp_id": "qadar.local",
            "expected_origins": ["https://qadar.local"],
            "storedSignCount": 5
        }"#;
        assert!(
            serde_json::from_str::<WebAuthnPolicy>(bad_policy_json).is_err(),
            "WebAuthnPolicy must deny unknown fields"
        );

        // 9. Wrong type ("webauthn.create") and truncated authData (< 37 bytes).
        let mut wrong_type = sc6.clone();
        wrong_type.client_data_json = wrong_type
            .client_data_json
            .replace("webauthn.get", "webauthn.create");
        assert_eq!(
            verify_webauthn_assertion(&wrong_type, &pk_hex, &challenge, &policy),
            Err(WebAuthnError::InvalidClientDataType {
                actual: "webauthn.create".to_string()
            })
        );

        let mut short_auth = sc6;
        short_auth.authenticator_data_hex = "00".repeat(36);
        assert_eq!(
            verify_webauthn_assertion(&short_auth, &pk_hex, &challenge, &policy),
            Err(WebAuthnError::InvalidAuthenticatorDataLength { actual: 36 })
        );
    }
}
