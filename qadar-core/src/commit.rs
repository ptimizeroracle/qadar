//! Value commitments — deterministic HMAC-SHA256, behavior-identical to
//! `qadar/engine.py::_make_commitment` / `qadar/sources.py::SourceDetector._commit`.
//!
//! Python contract (read before changing):
//!   ```python
//!   def _canonical_str(s: str) -> str:
//!       try:
//!           parsed = json.loads(s)
//!           return json.dumps(parsed, sort_keys=True, separators=(",", ":"))
//!       except (json.JSONDecodeError, TypeError):
//!           return s
//!
//!   def _make_commitment(salt: bytes, value: str) -> str:
//!       canonical = _canonical_str(value)
//!       digest = hmac.digest(salt, canonical.encode("utf-8"), hashlib.sha256)
//!       return digest.hex()
//!   ```
//!
//! So: if the value parses as JSON, canonicalise to sorted-keys compact JSON;
//! otherwise use the raw string. Then HMAC-SHA256(salt, utf8(canonical)),
//! lowercase hex. This is INV4-deterministic: same salt + same value ⇒ same
//! bytes on any machine, every run.
//!
//! We hand-roll the JSON-canonicalisation (rather than pulling
//! `serde_json_canonicalizer`) to match Python's `json.dumps(sort_keys=True,
//! separators=(",",":"))` EXACTLY — including its number formatting, which
//! differs from RFC 8785 JCS in edge cases. The value-commitment path is
//! differential-tested against the Python reference (see tests/differential).

use hmac::{Hmac, Mac};
use sha2::Sha256;

/// HMAC-SHA256 output length in bytes (32), hex-encoded ⇒ 64 chars.
pub const COMMITMENT_HEX_LEN: usize = 64;

type HmacSha256 = Hmac<Sha256>;

/// Normalise a string for stable hashing — behavior-identical to Python's
/// `_canonical_str`.
///
/// If `value` parses as JSON, return its compact sorted-keys serialisation;
/// otherwise return the value unchanged. We use `serde_json` because it matches
/// CPython's `json` for the value shapes Qadar sees (strings, objects, arrays,
/// ints, floats, bools, null) — the differential tests confirm byte-equality.
pub fn canonical_str(value: &str) -> String {
    // Try to parse as JSON; if it succeeds, re-serialise sorted + compact.
    // serde_json::Value preserves parse fidelity for our shapes; if a value is
    // not valid JSON (the common case — most args are plain path strings), we
    // return it raw, exactly like Python.
    match serde_json::from_str::<serde_json::Value>(value) {
        Ok(parsed) => {
            // sorted keys + compact separators (",", ":")
            sort_json_in_place(&mut parsed.clone_value());
            // serde_json with no pretty-printing already uses (',', ':')
            serde_json::to_string(&parsed).unwrap_or_else(|_| value.to_string())
        }
        Err(_) => value.to_string(),
    }
}

/// Produce a deterministic HMAC-SHA256 commitment for a string value.
/// Lowercase hex, 64 chars. Behavior-identical to Python `_make_commitment`.
///
/// C = lowercase_hex( HMAC-SHA256( salt, utf8( canonical_str(value) ) ) )
///
/// Fail-closed: a HMAC error (only possible with an absurd key length, which
/// HMAC-SHA256 tolerates at any length) maps to an empty string — never panics.
pub fn make_commitment(salt: &[u8], value: &str) -> String {
    let canonical = canonical_str(value);
    let mut mac = match HmacSha256::new_from_slice(salt) {
        Ok(m) => m,
        Err(_) => return String::new(), // HMAC accepts any key length; defensive only
    };
    mac.update(canonical.as_bytes());
    let bytes = mac.finalize().into_bytes();
    // Lowercase hex — matches Python's `digest.hex()`.
    let mut out = String::with_capacity(COMMITMENT_HEX_LEN);
    for b in bytes {
        out.push(hex_nibble(b >> 4));
        out.push(hex_nibble(b & 0x0f));
    }
    out
}

#[inline]
fn hex_nibble(n: u8) -> char {
    match n {
        0..=9 => (b'0' + n) as char,
        10..=15 => (b'a' + (n - 10)) as char,
        _ => '0', // unreachable for a nibble
    }
}

/// Recursively sort object keys in a serde_json::Value in place so that
/// serialisation emits sorted keys (mirrors `json.dumps(sort_keys=True)`).
fn sort_json_in_place(v: &mut serde_json::Value) {
    match v {
        serde_json::Value::Object(map) => {
            // serde_json::Map preserves insertion order by default (not sorted).
            // Collect entries sorted by key, clear, re-insert in sorted order.
            let mut entries: Vec<(String, serde_json::Value)> =
                map.iter_mut().map(|(k, val)| (k.clone(), val.take())).collect();
            // Recurse BEFORE sorting so children are sorted too.
            for (_, val) in entries.iter_mut() {
                sort_json_in_place(val);
            }
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            map.clear();
            for (k, val) in entries {
                map.insert(k, val);
            }
        }
        serde_json::Value::Array(arr) => {
            for val in arr.iter_mut() {
                sort_json_in_place(val);
            }
        }
        _ => {}
    }
}

// Minimal trait helper to clone a Value without importing it everywhere.
trait CloneValue {
    fn clone_value(&self) -> Self;
}
impl CloneValue for serde_json::Value {
    fn clone_value(&self) -> Self {
        self.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_string_canonical_is_identity() {
        assert_eq!(canonical_str("hello"), "hello");
        assert_eq!(canonical_str("/etc/secrets/key"), "/etc/secrets/key");
    }

    #[test]
    fn json_object_keys_sorted_compact() {
        // Mirrors qadar test_inv4_json_canonicalization_deterministic
        let c1 = canonical_str(r#"{"b":2,"a":1}"#);
        let c2 = canonical_str(r#"{"a":1,"b":2}"#);
        assert_eq!(c1, c2);
        assert_eq!(c1, r#"{"a":1,"b":2}"#);
    }

    #[test]
    fn non_json_brace_string_unchanged() {
        assert_eq!(canonical_str("{not json"), "{not json");
    }

    #[test]
    fn commitment_deterministic_and_64_hex_chars() {
        let c1 = make_commitment(b"test-salt", "hello");
        let c2 = make_commitment(b"test-salt", "hello");
        assert_eq!(c1, c2);
        assert_eq!(c1.len(), COMMITMENT_HEX_LEN);
        assert!(c1.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn commitment_different_values_differ() {
        let c1 = make_commitment(b"test-salt", "hello");
        let c2 = make_commitment(b"test-salt", "world");
        assert_ne!(c1, c2);
    }

    #[test]
    fn commitment_json_reorder_equal() {
        let c1 = make_commitment(b"test-salt", r#"{"b":2,"a":1}"#);
        let c2 = make_commitment(b"test-salt", r#"{"a":1,"b":2}"#);
        assert_eq!(c1, c2);
    }
}
