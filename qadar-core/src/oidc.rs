//! Keyless GitHub Actions OIDC / JWKS (RS256) verifier and Ed25519-signed
//! dynamic key-set / revocation snapshot verifier (`qadar#42`).
//!
//! Pure Rust, `#![forbid(unsafe_code)]`, zero network I/O (compiled identically
//! for native Rust, Python `abi3` wheels, and zero-dependency WebAssembly).
//!
//! Security invariants enforced fail-closed:
//! - Hard 8 KiB raw JWT cap; strict 3-part base64url-no-pad split (rejects JWE & `zip`).
//! - Duplicate-JSON-key rejection in both JWT header and payload.
//! - Server-pinned `alg == "RS256"` allowlist ONLY (blocks `alg: none` / HS256 confusion).
//! - Unconditional rejection of `jku`, `x5u`, and embedded `jwk` headers.
//! - Strict `kid` regex (`^[A-Za-z0-9_-]{1,128}$`) and `(issuer, kid)` lookup with zero fallback.
//! - Fail-closed JWKS snapshot expiry (`expires_at <= now_epoch`) and `revoked_kids` check.
//! - RSA modulus >= 2048 bits, `kty == "RSA"`, `use` absent/`"sig"`, `alg` absent/`"RS256"`.
//! - Strict scalar `iss` (blocks array `iss` CVE-2025-30144), exact custom `aud`,
//!   mandatory `exp`/`nbf`/`iat`/`sub`/`jti`, `leeway` default `0` s (max `300` s),
//!   immutable `repository_owner_id`/`repository_id`/`job_workflow_ref` pinning, and
//!   support for both legacy and post-2026-07-15 immutable `sub` claims.
//! - Typestate [`VerifiedOidcClaims`] constructed solely inside `Ok(())` after full verification.
//! - Zero raw JWT bytes interpolated into error messages (`GHSA-f9f8-rm49-7jv2`).

use std::collections::BTreeMap;
use std::fmt;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::{Signature as Ed25519Signature, Signer, SigningKey, VerifyingKey as Ed25519Key};
use rsa::pkcs1v15::{Signature as RsaSignature, VerifyingKey as RsaVerifyingKey};
use rsa::sha2::Sha256 as RsaSha256;
use rsa::signature::Verifier as RsaVerifier;
use rsa::traits::PublicKeyParts;
use rsa::{BigUint, RsaPublicKey};
use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Canonical GitHub Actions OIDC issuer URL.
pub const GITHUB_OIDC_ISS: &str = "https://token.actions.githubusercontent.com";

/// Hard ceiling on raw JWT token byte length (8 KiB) to block DoS/decompression bombs.
pub const MAX_JWT_BYTES: usize = 8 * 1024;

/// Hard ceiling on allowed clock skew leeway in seconds (default is 0).
pub const MAX_CLOCK_SKEW_SECS: u64 = 300;

/// Minimum accepted RSA modulus size in bits for RS256 JWKs.
pub const MIN_RSA_MODULUS_BITS: usize = 2048;

/// Domain-separation prefix for Ed25519-signed key-set / revocation snapshots.
const KEYSET_DOMAIN_PREFIX: &[u8] = b"qadar/v1/keyset\0";

fn default_github_issuer() -> String {
    GITHUB_OIDC_ISS.to_string()
}

/// Errors returned by OIDC JWT / JWKS or SignedKeySet verification.
///
/// Security invariant: NEVER interpolate raw JWT bytes or base64 segments into
/// any error message (`GHSA-f9f8-rm49-7jv2`).
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum OidcError {
    #[error("oidc token exceeds maximum length of {MAX_JWT_BYTES} bytes")]
    TokenTooLarge,
    #[error("oidc token must have exactly 3 dot-separated base64url segments")]
    InvalidStructure,
    #[error("oidc token segment is not valid unpadded base64url")]
    InvalidBase64Url,
    #[error("oidc token JSON is malformed or contains duplicate keys: {0}")]
    MalformedJson(String),
    #[error("oidc header alg must be pinned RS256")]
    ForbiddenAlgorithm,
    #[error("oidc header contains forbidden key or compression parameter ({0})")]
    ForbiddenHeader(&'static str),
    #[error("oidc header kid is missing or violates ^[A-Za-z0-9_-]{{1,128}}$")]
    InvalidKid,
    #[error("oidc policy expected_aud must be non-empty")]
    EmptyExpectedAudience,
    #[error("jwks snapshot expired (expires_at={expires_at} <= now={now})")]
    JwksSnapshotExpired { expires_at: u64, now: u64 },
    #[error("jwks snapshot issuer does not match pinned policy issuer")]
    JwksIssuerMismatch,
    #[error("oidc signing key kid is revoked")]
    KeyRevoked,
    #[error("oidc kid not found in pinned jwks snapshot")]
    UnknownKid,
    #[error("jwks snapshot contains duplicate entries for kid")]
    DuplicateJwkKid,
    #[error("jwk key is invalid or violates RSA RS256 constraints: {0}")]
    InvalidJwk(&'static str),
    #[error("oidc RS256 signature verification failed")]
    SignatureInvalid,
    #[error("oidc required claim missing or wrong JSON type: {0}")]
    InvalidClaim(&'static str),
    #[error("oidc iss claim does not match pinned issuer")]
    IssuerMismatch,
    #[error("oidc aud claim does not contain pinned expected_aud")]
    AudienceMismatch,
    #[error("oidc token is expired (exp={exp}, now={now})")]
    Expired { exp: u64, now: u64 },
    #[error("oidc token is not yet valid (nbf={nbf}, now={now})")]
    NotYetValid { nbf: u64, now: u64 },
    #[error("oidc identity claim mismatch: {0}")]
    ClaimPinMismatch(&'static str),
    #[error("signed key set error: {0}")]
    KeySetError(String),
}

/// Strict JSON value tree that rejects duplicate object keys during deserialization.
#[derive(Debug, Clone, PartialEq)]
enum StrictJsonValue {
    Null,
    Bool(bool),
    Int(i64),
    Uint(u64),
    Float(f64),
    String(String),
    Array(Vec<StrictJsonValue>),
    Object(BTreeMap<String, StrictJsonValue>),
}

impl<'de> Deserialize<'de> for StrictJsonValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct StrictVisitor;

        impl<'de> Visitor<'de> for StrictVisitor {
            type Value = StrictJsonValue;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a valid JSON value with unique object keys")
            }

            fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
                Ok(StrictJsonValue::Bool(v))
            }

            fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
                Ok(StrictJsonValue::Int(v))
            }

            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
                Ok(StrictJsonValue::Uint(v))
            }

            fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E> {
                Ok(StrictJsonValue::Float(v))
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(StrictJsonValue::String(v.to_string()))
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                Ok(StrictJsonValue::String(v))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(StrictJsonValue::Null)
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(StrictJsonValue::Null)
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut items = Vec::new();
                while let Some(elem) = seq.next_element::<StrictJsonValue>()? {
                    items.push(elem);
                }
                Ok(StrictJsonValue::Array(items))
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut out = BTreeMap::new();
                while let Some((k, v)) = map.next_entry::<String, StrictJsonValue>()? {
                    if out.contains_key(&k) {
                        return Err(de::Error::custom(format!("duplicate JSON key '{k}'")));
                    }
                    out.insert(k, v);
                }
                Ok(StrictJsonValue::Object(out))
            }
        }

        deserializer.deserialize_any(StrictVisitor)
    }
}

fn parse_strict_json_object(
    raw_bytes: &[u8],
) -> Result<BTreeMap<String, StrictJsonValue>, OidcError> {
    let raw_str =
        std::str::from_utf8(raw_bytes).map_err(|_| OidcError::MalformedJson("invalid UTF-8".into()))?;
    let val: StrictJsonValue = serde_json::from_str(raw_str)
        .map_err(|e| OidcError::MalformedJson(e.to_string()))?;
    match val {
        StrictJsonValue::Object(map) => Ok(map),
        _ => Err(OidcError::MalformedJson("expected JSON object".into())),
    }
}

/// Validate `kid` strictly against `^[A-Za-z0-9_-]{1,128}$`.
pub fn is_valid_kid(kid: &str) -> bool {
    !kid.is_empty()
        && kid.len() <= 128
        && kid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Check if a key identifier is revoked against a revocation list.
///
/// Matches either exact `<issuer>#<kid>` (scoped) or bare `<kid>` (global).
/// Empty `kid` values are never matched by empty revocation entries.
pub fn is_kid_revoked(revoked_kids: &[String], issuer: &str, kid: &str) -> bool {
    if kid.is_empty() || revoked_kids.is_empty() {
        return false;
    }
    let scoped = if issuer.is_empty() {
        None
    } else {
        Some(format!("{issuer}#{kid}"))
    };
    revoked_kids.iter().any(|entry| {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            return false;
        }
        trimmed == kid || scoped.as_deref() == Some(trimmed)
    })
}

/// Single JWK entry inside a [`JwksSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwkKey {
    pub kid: String,
    pub kty: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alg: Option<String>,
    #[serde(rename = "use", default, skip_serializing_if = "Option::is_none")]
    pub key_use: Option<String>,
    /// Base64url-encoded RSA modulus (`n`).
    #[serde(default)]
    pub n: String,
    /// Base64url-encoded RSA public exponent (`e`).
    #[serde(default)]
    pub e: String,
}

/// Time-bounded JWKS snapshot pinned to a specific OIDC issuer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwksSnapshot {
    #[serde(default = "default_github_issuer")]
    pub issuer: String,
    pub keys: Vec<JwkKey>,
    /// Unix epoch timestamp after which this JWKS snapshot MUST fail closed.
    pub expires_at: u64,
}

/// Relying-party verification policy for GitHub Actions OIDC JWTs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GithubOidcPolicy {
    /// Required custom relying-party audience (`aud` claim). Must be non-empty.
    pub expected_aud: String,
    /// Expected scalar `iss` claim (defaults to `https://token.actions.githubusercontent.com`).
    #[serde(default = "default_github_issuer")]
    pub expected_issuer: String,
    /// Optional GitHub repository owner login pin (`repository_owner`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository_owner: Option<String>,
    /// Recommended immutable GitHub repository owner ID pin (`repository_owner_id`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository_owner_id: Option<String>,
    /// Recommended immutable GitHub repository ID pin (`repository_id`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository_id: Option<String>,
    /// Optional `owner/repo` pin (`repository`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository: Option<String>,
    /// Optional Git ref pin (`ref`, e.g. `refs/heads/main`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_ref: Option<String>,
    /// Optional exact commit SHA pin (`sha`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha: Option<String>,
    /// Optional reusable/caller workflow reference pin (`job_workflow_ref`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job_workflow_ref: Option<String>,
    /// Allowed clock skew in seconds (default `0`, hard-capped at `300`).
    #[serde(default)]
    pub leeway_secs: u64,
}

/// Parsed components of a GitHub Actions `sub` claim (legacy and post-2026-07-15 immutable form).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedGithubSub {
    pub owner: String,
    pub owner_id: Option<String>,
    pub repo: String,
    pub repo_id: Option<String>,
    pub attributes: BTreeMap<String, String>,
}

fn decode_pct3a(s: &str) -> String {
    s.replace("%3A", ":").replace("%3a", ":")
}

/// Parse both legacy (`repo:OWNER/REPO:ref:refs/heads/main`) and post-2026-07-15
/// immutable (`repo:OWNER@OWNER-ID/REPO@REPO-ID:ref:refs/heads/main`) `sub` claims.
pub fn parse_github_sub(sub: &str) -> Option<ParsedGithubSub> {
    let rest = sub.strip_prefix("repo:")?;
    let mut parts = rest.split(':');
    let repo_segment = parts.next()?;
    let (owner_part, repo_part) = repo_segment.split_once('/')?;
    if owner_part.is_empty() || repo_part.is_empty() {
        return None;
    }

    let (owner, owner_id) = match owner_part.split_once('@') {
        Some((o, oid)) if !o.is_empty() && !oid.is_empty() => (o.to_string(), Some(oid.to_string())),
        Some(_) => return None,
        None => (owner_part.to_string(), None),
    };
    let (repo, repo_id) = match repo_part.split_once('@') {
        Some((r, rid)) if !r.is_empty() && !rid.is_empty() => (r.to_string(), Some(rid.to_string())),
        Some(_) => return None,
        None => (repo_part.to_string(), None),
    };

    let mut attributes = BTreeMap::new();
    while let Some(k) = parts.next() {
        let Some(v) = parts.next() else {
            break;
        };
        if !k.is_empty() {
            attributes.insert(k.to_string(), decode_pct3a(v));
        }
    }

    Some(ParsedGithubSub {
        owner,
        owner_id,
        repo,
        repo_id,
        attributes,
    })
}

/// Verified GitHub Actions OIDC claims extracted from a cryptographically verified RS256 JWT.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GithubOidcClaims {
    pub kid: String,
    pub iss: String,
    pub aud: Vec<String>,
    pub sub: String,
    pub jti: String,
    pub exp: u64,
    pub nbf: u64,
    pub iat: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository_owner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository_owner_id: Option<String>,
    #[serde(rename = "ref", default, skip_serializing_if = "Option::is_none")]
    pub git_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job_workflow_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parsed_sub: Option<ParsedGithubSub>,
}

/// Typestate proof wrapper constructed ONLY inside the `Ok(())` branch of
/// [`verify_github_oidc_jwt`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedOidcClaims(GithubOidcClaims);

impl VerifiedOidcClaims {
    /// Borrow the verified OIDC claims.
    pub fn claims(&self) -> &GithubOidcClaims {
        &self.0
    }

    /// Consume the typestate wrapper and return the verified claims.
    pub fn into_claims(self) -> GithubOidcClaims {
        self.0
    }
}

fn require_non_empty_string(
    obj: &BTreeMap<String, StrictJsonValue>,
    field: &'static str,
) -> Result<String, OidcError> {
    match obj.get(field) {
        Some(StrictJsonValue::String(s)) if !s.is_empty() => Ok(s.clone()),
        _ => Err(OidcError::InvalidClaim(field)),
    }
}

fn optional_string(
    obj: &BTreeMap<String, StrictJsonValue>,
    field: &'static str,
) -> Result<Option<String>, OidcError> {
    match obj.get(field) {
        None | Some(StrictJsonValue::Null) => Ok(None),
        Some(StrictJsonValue::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(OidcError::InvalidClaim(field)),
    }
}

fn require_u64_claim(
    obj: &BTreeMap<String, StrictJsonValue>,
    field: &'static str,
) -> Result<u64, OidcError> {
    match obj.get(field) {
        Some(StrictJsonValue::Uint(v)) => Ok(*v),
        Some(StrictJsonValue::Int(v)) if *v >= 0 => Ok(*v as u64),
        _ => Err(OidcError::InvalidClaim(field)),
    }
}

fn extract_aud_claim(obj: &BTreeMap<String, StrictJsonValue>) -> Result<Vec<String>, OidcError> {
    match obj.get("aud") {
        Some(StrictJsonValue::String(s)) if !s.is_empty() => Ok(vec![s.clone()]),
        Some(StrictJsonValue::Array(items)) if !items.is_empty() => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    StrictJsonValue::String(s) if !s.is_empty() => out.push(s.clone()),
                    _ => return Err(OidcError::InvalidClaim("aud")),
                }
            }
            Ok(out)
        }
        _ => Err(OidcError::InvalidClaim("aud")),
    }
}

fn decode_rsa_jwk(jwk: &JwkKey) -> Result<RsaPublicKey, OidcError> {
    if jwk.kty != "RSA" {
        return Err(OidcError::InvalidJwk("kty must be RSA"));
    }
    if let Some(key_use) = &jwk.key_use {
        if key_use != "sig" {
            return Err(OidcError::InvalidJwk("use must be sig when present"));
        }
    }
    if let Some(alg) = &jwk.alg {
        if alg != "RS256" {
            return Err(OidcError::InvalidJwk("alg must be RS256 when present"));
        }
    }
    let n_bytes = URL_SAFE_NO_PAD
        .decode(jwk.n.as_bytes())
        .map_err(|_| OidcError::InvalidJwk("invalid base64url modulus n"))?;
    let e_bytes = URL_SAFE_NO_PAD
        .decode(jwk.e.as_bytes())
        .map_err(|_| OidcError::InvalidJwk("invalid base64url exponent e"))?;
    if n_bytes.is_empty() || e_bytes.is_empty() {
        return Err(OidcError::InvalidJwk("empty RSA modulus or exponent"));
    }

    let n = BigUint::from_bytes_be(&n_bytes);
    let e = BigUint::from_bytes_be(&e_bytes);
    if n.bits() < MIN_RSA_MODULUS_BITS {
        return Err(OidcError::InvalidJwk("RSA modulus must be >= 2048 bits"));
    }
    let rsa_pub =
        RsaPublicKey::new(n, e).map_err(|_| OidcError::InvalidJwk("invalid RSA public key"))?;
    if rsa_pub.size() * 8 < MIN_RSA_MODULUS_BITS {
        return Err(OidcError::InvalidJwk("RSA modulus must be >= 2048 bits"));
    }
    Ok(rsa_pub)
}

/// Extract the validated `kid` from a raw JWT header without verifying signature.
///
/// Useful for callers that need to know whether a `kid` is missing from a cached
/// JWKS snapshot before triggering a rate-limited JWKS refetch. Still enforces
/// the 8 KiB cap, 3-part structure, `alg == "RS256"`, forbidden header checks,
/// duplicate-key rejection, and strict `kid` regex.
pub fn extract_unverified_jwt_kid(raw_jwt: &str) -> Result<String, OidcError> {
    if raw_jwt.len() > MAX_JWT_BYTES {
        return Err(OidcError::TokenTooLarge);
    }
    let mut split = raw_jwt.split('.');
    let Some(hdr_b64) = split.next() else {
        return Err(OidcError::InvalidStructure);
    };
    let Some(payload_b64) = split.next() else {
        return Err(OidcError::InvalidStructure);
    };
    let Some(sig_b64) = split.next() else {
        return Err(OidcError::InvalidStructure);
    };
    if split.next().is_some()
        || hdr_b64.is_empty()
        || payload_b64.is_empty()
        || sig_b64.is_empty()
    {
        return Err(OidcError::InvalidStructure);
    }

    let hdr_bytes = URL_SAFE_NO_PAD
        .decode(hdr_b64.as_bytes())
        .map_err(|_| OidcError::InvalidBase64Url)?;
    let hdr_obj = parse_strict_json_object(&hdr_bytes)?;

    for forbidden in ["jku", "x5u", "jwk", "zip", "enc"] {
        if hdr_obj.contains_key(forbidden) {
            return Err(OidcError::ForbiddenHeader(forbidden));
        }
    }
    match hdr_obj.get("alg") {
        Some(StrictJsonValue::String(alg)) if alg == "RS256" => {}
        _ => return Err(OidcError::ForbiddenAlgorithm),
    }
    match hdr_obj.get("kid") {
        Some(StrictJsonValue::String(kid)) if is_valid_kid(kid) => Ok(kid.clone()),
        _ => Err(OidcError::InvalidKid),
    }
}

/// Strictly verify a GitHub Actions OIDC RS256 JWT against a pinned [`JwksSnapshot`]
/// and [`GithubOidcPolicy`].
///
/// Fail-closed on every cryptographic, structural, freshness, revocation, and
/// claim-pinning invariant.
pub fn verify_github_oidc_jwt(
    raw_jwt: &str,
    snapshot: &JwksSnapshot,
    policy: &GithubOidcPolicy,
    now_epoch: u64,
    revoked_kids: &[String],
    issuer_alias: &str,
) -> Result<VerifiedOidcClaims, OidcError> {
    if policy.expected_aud.trim().is_empty() {
        return Err(OidcError::EmptyExpectedAudience);
    }
    if raw_jwt.len() > MAX_JWT_BYTES {
        return Err(OidcError::TokenTooLarge);
    }

    let mut split = raw_jwt.split('.');
    let Some(hdr_b64) = split.next() else {
        return Err(OidcError::InvalidStructure);
    };
    let Some(payload_b64) = split.next() else {
        return Err(OidcError::InvalidStructure);
    };
    let Some(sig_b64) = split.next() else {
        return Err(OidcError::InvalidStructure);
    };
    if split.next().is_some()
        || hdr_b64.is_empty()
        || payload_b64.is_empty()
        || sig_b64.is_empty()
    {
        return Err(OidcError::InvalidStructure);
    }

    let hdr_bytes = URL_SAFE_NO_PAD
        .decode(hdr_b64.as_bytes())
        .map_err(|_| OidcError::InvalidBase64Url)?;
    let payload_bytes = URL_SAFE_NO_PAD
        .decode(payload_b64.as_bytes())
        .map_err(|_| OidcError::InvalidBase64Url)?;
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(sig_b64.as_bytes())
        .map_err(|_| OidcError::InvalidBase64Url)?;

    // 1. Strict header validation (duplicate keys, alg pinning, forbidden headers, kid regex).
    let hdr_obj = parse_strict_json_object(&hdr_bytes)?;
    for forbidden in ["jku", "x5u", "jwk", "zip", "enc"] {
        if hdr_obj.contains_key(forbidden) {
            return Err(OidcError::ForbiddenHeader(forbidden));
        }
    }
    match hdr_obj.get("alg") {
        Some(StrictJsonValue::String(alg)) if alg == "RS256" => {}
        _ => return Err(OidcError::ForbiddenAlgorithm),
    }
    let kid = match hdr_obj.get("kid") {
        Some(StrictJsonValue::String(k)) if is_valid_kid(k) => k.clone(),
        _ => return Err(OidcError::InvalidKid),
    };

    // 2. Snapshot issuer binding, expiry (fail-closed), and revocation check.
    let expected_issuer = if policy.expected_issuer.is_empty() {
        GITHUB_OIDC_ISS
    } else {
        policy.expected_issuer.as_str()
    };
    if snapshot.issuer != expected_issuer {
        return Err(OidcError::JwksIssuerMismatch);
    }
    if snapshot.expires_at <= now_epoch {
        return Err(OidcError::JwksSnapshotExpired {
            expires_at: snapshot.expires_at,
            now: now_epoch,
        });
    }
    if is_kid_revoked(revoked_kids, expected_issuer, &kid)
        || (!issuer_alias.is_empty() && is_kid_revoked(revoked_kids, issuer_alias, &kid))
    {
        return Err(OidcError::KeyRevoked);
    }

    // 3. Exact (issuer, kid) lookup in snapshot — zero silent fallback.
    let mut matched_key: Option<&JwkKey> = None;
    for key in &snapshot.keys {
        if key.kid == kid {
            if matched_key.is_some() {
                return Err(OidcError::DuplicateJwkKid);
            }
            matched_key = Some(key);
        }
    }
    let jwk = matched_key.ok_or(OidcError::UnknownKid)?;
    let rsa_pub = decode_rsa_jwk(jwk)?;

    // 4. Cryptographic RS256 signature verification over raw "<hdr_b64>.<payload_b64>".
    let signing_input = format!("{hdr_b64}.{payload_b64}");
    let rsa_sig =
        RsaSignature::try_from(sig_bytes.as_slice()).map_err(|_| OidcError::SignatureInvalid)?;
    let verifying_key = RsaVerifyingKey::<RsaSha256>::new(rsa_pub);
    verifying_key
        .verify(signing_input.as_bytes(), &rsa_sig)
        .map_err(|_| OidcError::SignatureInvalid)?;

    // 5. Strict payload JSON & claims validation (no duplicate keys, scalar iss, required claims).
    let payload_obj = parse_strict_json_object(&payload_bytes)?;
    let iss = require_non_empty_string(&payload_obj, "iss")?;
    if iss != expected_issuer {
        return Err(OidcError::IssuerMismatch);
    }
    let aud = extract_aud_claim(&payload_obj)?;
    if !aud.iter().any(|a| a == &policy.expected_aud) {
        return Err(OidcError::AudienceMismatch);
    }
    let sub = require_non_empty_string(&payload_obj, "sub")?;
    let jti = require_non_empty_string(&payload_obj, "jti")?;
    let exp = require_u64_claim(&payload_obj, "exp")?;
    let nbf = require_u64_claim(&payload_obj, "nbf")?;
    let iat = require_u64_claim(&payload_obj, "iat")?;

    let leeway = policy.leeway_secs.min(MAX_CLOCK_SKEW_SECS);
    if now_epoch.saturating_add(leeway) < nbf {
        return Err(OidcError::NotYetValid {
            nbf,
            now: now_epoch,
        });
    }
    if exp <= now_epoch.saturating_sub(leeway) {
        return Err(OidcError::Expired {
            exp,
            now: now_epoch,
        });
    }

    let repository = optional_string(&payload_obj, "repository")?;
    let repository_id = optional_string(&payload_obj, "repository_id")?;
    let repository_owner = optional_string(&payload_obj, "repository_owner")?;
    let repository_owner_id = optional_string(&payload_obj, "repository_owner_id")?;
    let git_ref = optional_string(&payload_obj, "ref")?;
    let sha = optional_string(&payload_obj, "sha")?;
    let job_workflow_ref = optional_string(&payload_obj, "job_workflow_ref")?;

    if let Some(expected) = &policy.repository_owner {
        if repository_owner.as_deref() != Some(expected.as_str()) {
            return Err(OidcError::ClaimPinMismatch("repository_owner"));
        }
    }
    if let Some(expected) = &policy.repository_owner_id {
        if repository_owner_id.as_deref() != Some(expected.as_str()) {
            return Err(OidcError::ClaimPinMismatch("repository_owner_id"));
        }
    }
    if let Some(expected) = &policy.repository_id {
        if repository_id.as_deref() != Some(expected.as_str()) {
            return Err(OidcError::ClaimPinMismatch("repository_id"));
        }
    }
    if let Some(expected) = &policy.repository {
        if repository.as_deref() != Some(expected.as_str()) {
            return Err(OidcError::ClaimPinMismatch("repository"));
        }
    }
    if let Some(expected) = &policy.git_ref {
        if git_ref.as_deref() != Some(expected.as_str()) {
            return Err(OidcError::ClaimPinMismatch("ref"));
        }
    }
    if let Some(expected) = &policy.sha {
        if sha.as_deref() != Some(expected.as_str()) {
            return Err(OidcError::ClaimPinMismatch("sha"));
        }
    }
    if let Some(expected) = &policy.job_workflow_ref {
        if job_workflow_ref.as_deref() != Some(expected.as_str()) {
            return Err(OidcError::ClaimPinMismatch("job_workflow_ref"));
        }
    }

    let parsed_sub = parse_github_sub(&sub);

    // Typestate construction: only reachable after full RS256 + claim verification.
    Ok(VerifiedOidcClaims(GithubOidcClaims {
        kid,
        iss,
        aud,
        sub,
        jti,
        exp,
        nbf,
        iat,
        repository,
        repository_id,
        repository_owner,
        repository_owner_id,
        git_ref,
        sha,
        job_workflow_ref,
        parsed_sub,
    }))
}

/// Canonical payload for an Ed25519-signed dynamic key-set & revocation update.
///
/// Fields are strictly alphabetical so compact `serde_json::to_vec` produces
/// deterministic canonical bytes across runtimes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeySetPayload {
    pub exp: u64,
    pub issued_at: u64,
    pub issuer: String,
    #[serde(default)]
    pub revoked_kids: Vec<String>,
    pub seq: u64,
    #[serde(default)]
    pub trusted_issuers: BTreeMap<String, String>,
}

/// Ed25519-signed dynamic key-set / revocation snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedKeySet {
    pub payload: KeySetPayload,
    pub signature_hex: String,
}

fn framed_key_set_bytes(payload: &KeySetPayload) -> Result<Vec<u8>, OidcError> {
    let canonical = serde_json::to_vec(payload)
        .map_err(|e| OidcError::KeySetError(format!("canonicalization failed: {e}")))?;
    let mut framed = Vec::with_capacity(KEYSET_DOMAIN_PREFIX.len() + 8 + canonical.len());
    framed.extend_from_slice(KEYSET_DOMAIN_PREFIX);
    framed.extend_from_slice(&(canonical.len() as u64).to_be_bytes());
    framed.extend_from_slice(&canonical);
    Ok(framed)
}

/// Sign a [`KeySetPayload`] with a 32-byte hex Ed25519 signing key.
pub fn sign_key_set(
    signing_key_hex: &str,
    payload: &KeySetPayload,
) -> Result<SignedKeySet, OidcError> {
    let raw = hex::decode(signing_key_hex.trim())
        .map_err(|e| OidcError::KeySetError(format!("invalid signing key hex: {e}")))?;
    let key_bytes: [u8; 32] = raw
        .try_into()
        .map_err(|_| OidcError::KeySetError("signing key must be 32 bytes".into()))?;
    let signing_key = SigningKey::from_bytes(&key_bytes);
    let framed = framed_key_set_bytes(payload)?;
    let sig = signing_key.sign(&framed);
    Ok(SignedKeySet {
        payload: payload.clone(),
        signature_hex: hex::encode(sig.to_bytes()),
    })
}

/// Verify a [`SignedKeySet`] against an authority's pinned Ed25519 public key
/// (`verify_strict` + `is_weak()`) and current Unix epoch timestamp.
///
/// Fail-closed on malformed hex, weak public key, invalid signature, or
/// expired snapshot (`payload.exp <= now_epoch`).
pub fn verify_signed_key_set(
    signed: &SignedKeySet,
    authority_pubkey_hex: &str,
    now_epoch: u64,
) -> Result<(), OidcError> {
    let pub_raw = hex::decode(authority_pubkey_hex.trim())
        .map_err(|e| OidcError::KeySetError(format!("invalid pubkey hex: {e}")))?;
    let pub_bytes: [u8; 32] = pub_raw
        .try_into()
        .map_err(|_| OidcError::KeySetError("authority pubkey must be 32 bytes".into()))?;
    let vk = Ed25519Key::from_bytes(&pub_bytes)
        .map_err(|e| OidcError::KeySetError(format!("invalid Ed25519 pubkey: {e}")))?;
    if vk.is_weak() {
        return Err(OidcError::KeySetError(
            "authority Ed25519 public key is weak (small-order point)".into(),
        ));
    }

    let sig_raw = hex::decode(signed.signature_hex.trim())
        .map_err(|e| OidcError::KeySetError(format!("invalid signature hex: {e}")))?;
    let sig_bytes: [u8; 64] = sig_raw
        .try_into()
        .map_err(|_| OidcError::KeySetError("signature must be 64 bytes".into()))?;
    let sig = Ed25519Signature::from_bytes(&sig_bytes);

    let framed = framed_key_set_bytes(&signed.payload)?;
    vk.verify_strict(&framed, &sig)
        .map_err(|_| OidcError::KeySetError("key set signature verification failed".into()))?;

    if signed.payload.exp <= now_epoch {
        return Err(OidcError::KeySetError(format!(
            "signed key set expired: exp={} <= now={}",
            signed.payload.exp, now_epoch
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attestation::generate_keypair;
    use rand_core::OsRng;
    use rsa::pkcs1v15::SigningKey as RsaSigningKey;
    use rsa::signature::{SignatureEncoding, Signer as RsaSigner};
    use rsa::RsaPrivateKey;

    fn make_rsa_keypair(bits: usize, kid: &str) -> (RsaPrivateKey, JwkKey) {
        let sk = RsaPrivateKey::new(&mut OsRng, bits).expect("rsa keygen");
        let pk = RsaPublicKey::from(&sk);
        let jwk = JwkKey {
            kid: kid.to_string(),
            kty: "RSA".to_string(),
            alg: Some("RS256".to_string()),
            key_use: Some("sig".to_string()),
            n: URL_SAFE_NO_PAD.encode(pk.n().to_bytes_be()),
            e: URL_SAFE_NO_PAD.encode(pk.e().to_bytes_be()),
        };
        (sk, jwk)
    }

    fn sign_rs256_jwt(sk: &RsaPrivateKey, header_json: &str, payload_json: &str) -> String {
        let hdr_b64 = URL_SAFE_NO_PAD.encode(header_json.as_bytes());
        let pay_b64 = URL_SAFE_NO_PAD.encode(payload_json.as_bytes());
        let input = format!("{hdr_b64}.{pay_b64}");
        let signing_key = RsaSigningKey::<RsaSha256>::new(sk.clone());
        let sig = signing_key.sign(input.as_bytes());
        let sig_b64 = URL_SAFE_NO_PAD.encode(sig.to_bytes());
        format!("{input}.{sig_b64}")
    }

    fn default_policy() -> GithubOidcPolicy {
        GithubOidcPolicy {
            expected_aud: "https://qadar.example/deploy".to_string(),
            expected_issuer: GITHUB_OIDC_ISS.to_string(),
            repository_owner: Some("ptimizeroracle".to_string()),
            repository_owner_id: Some("123456".to_string()),
            repository_id: Some("987654".to_string()),
            repository: Some("ptimizeroracle/qadar".to_string()),
            git_ref: Some("refs/heads/master".to_string()),
            sha: Some("deadbeef".to_string()),
            job_workflow_ref: Some(
                "ptimizeroracle/qadar/.github/workflows/ci.yml@refs/heads/master".to_string(),
            ),
            leeway_secs: 0,
        }
    }

    fn valid_payload_json() -> &'static str {
        r#"{
            "iss": "https://token.actions.githubusercontent.com",
            "aud": "https://qadar.example/deploy",
            "sub": "repo:ptimizeroracle@123456/qadar@987654:ref:refs/heads/master",
            "jti": "jti-0001",
            "exp": 1900000300,
            "nbf": 1900000000,
            "iat": 1900000000,
            "repository": "ptimizeroracle/qadar",
            "repository_id": "987654",
            "repository_owner": "ptimizeroracle",
            "repository_owner_id": "123456",
            "ref": "refs/heads/master",
            "sha": "deadbeef",
            "job_workflow_ref": "ptimizeroracle/qadar/.github/workflows/ci.yml@refs/heads/master"
        }"#
    }

    #[test]
    fn valid_rs256_jwt_verifies_and_parses_immutable_sub() {
        let (sk, jwk) = make_rsa_keypair(2048, "gh-key-1");
        let snapshot = JwksSnapshot {
            issuer: GITHUB_OIDC_ISS.to_string(),
            keys: vec![jwk],
            expires_at: 1_900_003_600,
        };
        let jwt = sign_rs256_jwt(
            &sk,
            r#"{"alg":"RS256","typ":"JWT","kid":"gh-key-1"}"#,
            valid_payload_json(),
        );
        let verified =
            verify_github_oidc_jwt(&jwt, &snapshot, &default_policy(), 1_900_000_050, &[], "ci")
                .expect("valid OIDC JWT must verify");
        let claims = verified.claims();
        assert_eq!(claims.jti, "jti-0001");
        assert_eq!(claims.kid, "gh-key-1");
        let parsed = claims.parsed_sub.as_ref().expect("parsed sub");
        assert_eq!(parsed.owner, "ptimizeroracle");
        assert_eq!(parsed.owner_id.as_deref(), Some("123456"));
        assert_eq!(parsed.repo, "qadar");
        assert_eq!(parsed.repo_id.as_deref(), Some("987654"));
    }

    #[test]
    fn rejects_alg_none_hs256_forbidden_headers_bad_kid_and_duplicates() {
        let (sk, jwk) = make_rsa_keypair(2048, "gh-key-1");
        let snapshot = JwksSnapshot {
            issuer: GITHUB_OIDC_ISS.to_string(),
            keys: vec![jwk],
            expires_at: 1_900_003_600,
        };
        let policy = default_policy();
        let now = 1_900_000_050;

        // alg: none / NoNe / HS256
        for hdr in [
            r#"{"alg":"none","kid":"gh-key-1"}"#,
            r#"{"alg":"NoNe","kid":"gh-key-1"}"#,
            r#"{"alg":"HS256","kid":"gh-key-1"}"#,
            r#"{"alg":"ES256","kid":"gh-key-1"}"#,
        ] {
            let jwt = sign_rs256_jwt(&sk, hdr, valid_payload_json());
            assert_eq!(
                verify_github_oidc_jwt(&jwt, &snapshot, &policy, now, &[], "ci"),
                Err(OidcError::ForbiddenAlgorithm)
            );
        }

        // jku / x5u / jwk / zip forbidden headers
        for (hdr, expected_key) in [
            (r#"{"alg":"RS256","kid":"gh-key-1","jku":"https://evil.example/jwks"}"#, "jku"),
            (r#"{"alg":"RS256","kid":"gh-key-1","x5u":"https://evil.example/cert"}"#, "x5u"),
            (r#"{"alg":"RS256","kid":"gh-key-1","jwk":{"kty":"RSA"}}"#, "jwk"),
            (r#"{"alg":"RS256","kid":"gh-key-1","zip":"DEF"}"#, "zip"),
        ] {
            let jwt = sign_rs256_jwt(&sk, hdr, valid_payload_json());
            assert_eq!(
                verify_github_oidc_jwt(&jwt, &snapshot, &policy, now, &[], "ci"),
                Err(OidcError::ForbiddenHeader(expected_key))
            );
        }

        // kid traversal / numeric kid
        for hdr in [
            r#"{"alg":"RS256","kid":"../etc/passwd"}"#,
            r#"{"alg":"RS256","kid":12345}"#,
            r#"{"alg":"RS256"}"#,
        ] {
            let jwt = sign_rs256_jwt(&sk, hdr, valid_payload_json());
            assert_eq!(
                verify_github_oidc_jwt(&jwt, &snapshot, &policy, now, &[], "ci"),
                Err(OidcError::InvalidKid)
            );
        }

        // Duplicate JSON keys in payload
        let dup_payload = r#"{"iss":"https://evil.example","iss":"https://token.actions.githubusercontent.com","aud":"https://qadar.example/deploy","sub":"repo:a/b","jti":"j1","exp":1900000300,"nbf":1900000000,"iat":1900000000}"#;
        let dup_jwt = sign_rs256_jwt(
            &sk,
            r#"{"alg":"RS256","kid":"gh-key-1"}"#,
            dup_payload,
        );
        let err = verify_github_oidc_jwt(&dup_jwt, &snapshot, &policy, now, &[], "ci")
            .expect_err("duplicate key must fail");
        assert!(matches!(err, OidcError::MalformedJson(_)));
        assert!(!err.to_string().contains(&dup_jwt));

        // 5-part JWE and >8 KB JWT
        assert_eq!(
            verify_github_oidc_jwt("a.b.c.d.e", &snapshot, &policy, now, &[], "ci"),
            Err(OidcError::InvalidStructure)
        );
        let huge = format!("{}.{}.{}", "a".repeat(3000), "b".repeat(3000), "c".repeat(3000));
        assert_eq!(
            verify_github_oidc_jwt(&huge, &snapshot, &policy, now, &[], "ci"),
            Err(OidcError::TokenTooLarge)
        );
    }

    #[test]
    fn rejects_weak_rsa_unknown_kid_array_iss_expired_cache_revoked_and_claim_spoof() {
        let (sk_good, jwk_good) = make_rsa_keypair(2048, "gh-key-good");
        let (sk_weak, jwk_weak) = make_rsa_keypair(1024, "gh-key-weak");
        let snapshot = JwksSnapshot {
            issuer: GITHUB_OIDC_ISS.to_string(),
            keys: vec![jwk_good, jwk_weak],
            expires_at: 1_900_003_600,
        };
        let policy = default_policy();
        let now = 1_900_000_050;

        // Weak 1024-bit RSA JWK rejected
        let weak_jwt = sign_rs256_jwt(
            &sk_weak,
            r#"{"alg":"RS256","kid":"gh-key-weak"}"#,
            valid_payload_json(),
        );
        assert!(matches!(
            verify_github_oidc_jwt(&weak_jwt, &snapshot, &policy, now, &[], "ci"),
            Err(OidcError::InvalidJwk(_))
        ));

        // Unknown kid has ZERO silent fallback to gh-key-good
        let unknown_kid_jwt = sign_rs256_jwt(
            &sk_good,
            r#"{"alg":"RS256","kid":"gh-key-missing"}"#,
            valid_payload_json(),
        );
        assert_eq!(
            verify_github_oidc_jwt(&unknown_kid_jwt, &snapshot, &policy, now, &[], "ci"),
            Err(OidcError::UnknownKid)
        );

        // Revoked kid rejected
        let valid_jwt = sign_rs256_jwt(
            &sk_good,
            r#"{"alg":"RS256","kid":"gh-key-good"}"#,
            valid_payload_json(),
        );
        assert_eq!(
            verify_github_oidc_jwt(
                &valid_jwt,
                &snapshot,
                &policy,
                now,
                &["gh-key-good".to_string()],
                "ci"
            ),
            Err(OidcError::KeyRevoked)
        );
        assert_eq!(
            verify_github_oidc_jwt(
                &valid_jwt,
                &snapshot,
                &policy,
                now,
                &["ci#gh-key-good".to_string()],
                "ci"
            ),
            Err(OidcError::KeyRevoked)
        );

        // Expired JWKS snapshot fails closed
        let mut expired_snap = snapshot.clone();
        expired_snap.expires_at = now;
        assert_eq!(
            verify_github_oidc_jwt(&valid_jwt, &expired_snap, &policy, now, &[], "ci"),
            Err(OidcError::JwksSnapshotExpired {
                expires_at: now,
                now
            })
        );

        // Array-typed iss rejected (CVE-2025-30144)
        let arr_iss_payload = valid_payload_json().replace(
            r#""iss": "https://token.actions.githubusercontent.com""#,
            r#""iss": ["https://token.actions.githubusercontent.com"]"#,
        );
        let arr_iss_jwt = sign_rs256_jwt(
            &sk_good,
            r#"{"alg":"RS256","kid":"gh-key-good"}"#,
            &arr_iss_payload,
        );
        assert_eq!(
            verify_github_oidc_jwt(&arr_iss_jwt, &snapshot, &policy, now, &[], "ci"),
            Err(OidcError::InvalidClaim("iss"))
        );

        // Cross-repo owner_id spoof rejected
        let spoof_payload = valid_payload_json().replace("123456", "999999");
        let spoof_jwt = sign_rs256_jwt(
            &sk_good,
            r#"{"alg":"RS256","kid":"gh-key-good"}"#,
            &spoof_payload,
        );
        assert_eq!(
            verify_github_oidc_jwt(&spoof_jwt, &snapshot, &policy, now, &[], "ci"),
            Err(OidcError::ClaimPinMismatch("repository_owner_id"))
        );

        // nbf inclusive / exp exclusive boundaries (leeway = 0)
        assert!(verify_github_oidc_jwt(&valid_jwt, &snapshot, &policy, 1_900_000_000, &[], "ci")
            .is_ok());
        assert_eq!(
            verify_github_oidc_jwt(&valid_jwt, &snapshot, &policy, 1_899_999_999, &[], "ci"),
            Err(OidcError::NotYetValid {
                nbf: 1_900_000_000,
                now: 1_899_999_999
            })
        );
        assert_eq!(
            verify_github_oidc_jwt(&valid_jwt, &snapshot, &policy, 1_900_000_300, &[], "ci"),
            Err(OidcError::Expired {
                exp: 1_900_000_300,
                now: 1_900_000_300
            })
        );
    }

    #[test]
    fn signed_key_set_verifies_and_fails_closed_on_tamper_weak_key_or_expiry() {
        let (sk, pk) = generate_keypair();
        let payload = KeySetPayload {
            exp: 1_900_003_600,
            issued_at: 1_900_000_000,
            issuer: "security-authority".to_string(),
            revoked_kids: vec!["human-approver#old-yubikey".to_string()],
            seq: 7,
            trusted_issuers: BTreeMap::from([("ci#k2".to_string(), pk.clone())]),
        };
        let signed = sign_key_set(&sk, &payload).expect("sign key set");
        assert!(verify_signed_key_set(&signed, &pk, 1_900_000_100).is_ok());

        // Expired snapshot fails closed
        assert!(verify_signed_key_set(&signed, &pk, 1_900_003_600).is_err());

        // Tampered revocation list fails closed
        let mut tampered = signed.clone();
        tampered.payload.revoked_kids.clear();
        assert!(verify_signed_key_set(&tampered, &pk, 1_900_000_100).is_err());

        // Weak small-order Ed25519 identity pubkey rejected
        let identity_hex = "0100000000000000000000000000000000000000000000000000000000000000";
        assert!(verify_signed_key_set(&signed, identity_hex, 1_900_000_100).is_err());
    }
}
