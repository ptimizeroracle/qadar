//! Canonical Event IR for Qadar v0.2 (§2.1 of `docs/PLAN.md`).
//!
//! Every trace event — whether from a signed Ed25519 capability attestation,
//! a Claude Code JSONL trajectory, or an OTLP `gen_ai.*` span — normalizes
//! into this strict 11-field intermediate representation.

use serde::{Deserialize, Serialize};

/// Category of a canonical trajectory event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    ToolCall,
    ToolResult,
    UserApproval,
    Compaction,
    Attestation,
    PolicyChange,
}

/// Execution or verification status of an event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventStatus {
    Ok,
    Error,
    Denied,
    Unknown,
}

/// Provenance trust tier of an event.
///
/// Only cryptographically verified Ed25519 attestations from a pinned issuer
/// may hold `TrustTier::VerifiedSig`. Untrusted callers can never self-assert
/// `VerifiedSig` (prevents CWE-915 mass-assignment).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustTier {
    VerifiedSig,
    User,
    System,
    Untrusted,
}

const fn default_trust_tier() -> TrustTier {
    TrustTier::Untrusted
}

/// Strict 11-field canonical event IR.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalEvent {
    /// Monotonic 0-based event index within the run.
    pub seq: u64,
    /// Unique event identifier (used in minimal witness traces).
    pub event_id: String,
    /// Session / trajectory identifier.
    pub run_id: String,
    /// Event category.
    pub kind: EventKind,
    /// Tool or predicate name (e.g. `"Bash"`, `"Edit"`, `"deploy.prod"`, `"tests_passed"`).
    pub tool: String,
    /// Scoped entity identifier (e.g. `"ORD-99"`, `"payments"`, `"repo:main"`, or `run_id` fallback).
    pub entity_key: String,
    /// Event status.
    pub status: EventStatus,
    /// Optional artifact/commit hash binding (e.g. `"sha256:abc123"`), `""` if unbound.
    #[serde(default)]
    pub state_hash: String,
    /// Attestation issuer ID (e.g. `"ci-runner"`, `"human-approver"`), `""` for unsigned traces.
    #[serde(default)]
    pub issuer: String,
    /// Provenance trust tier (defaults to `Untrusted` — fail-closed).
    #[serde(default = "default_trust_tier")]
    pub trust_tier: TrustTier,
    /// Unix epoch seconds (`0` if absent).
    #[serde(default)]
    pub ts_epoch: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_event_round_trip_json() {
        let ev = CanonicalEvent {
            seq: 2,
            event_id: "e2".to_string(),
            run_id: "run-42".to_string(),
            kind: EventKind::Attestation,
            tool: "tests_passed".to_string(),
            entity_key: "payments".to_string(),
            status: EventStatus::Ok,
            state_hash: "sha256:abc123".to_string(),
            issuer: "ci-runner".to_string(),
            trust_tier: TrustTier::VerifiedSig,
            ts_epoch: 1_900_000_000,
        };

        let json = serde_json::to_string(&ev).expect("serialize");
        assert!(json.contains("\"kind\":\"attestation\""));
        assert!(json.contains("\"status\":\"ok\""));
        assert!(json.contains("\"trust_tier\":\"verified_sig\""));

        let decoded: CanonicalEvent = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(decoded, ev);
    }

    #[test]
    fn omitted_optional_fields_default_fail_closed() {
        let raw = r#"{
            "seq": 0,
            "event_id": "e0",
            "run_id": "r1",
            "kind": "tool_call",
            "tool": "Bash",
            "entity_key": "repo:main",
            "status": "ok"
        }"#;
        let ev: CanonicalEvent = serde_json::from_str(raw).expect("deserialize");
        assert_eq!(ev.state_hash, "");
        assert_eq!(ev.issuer, "");
        assert_eq!(ev.trust_tier, TrustTier::Untrusted);
        assert_eq!(ev.ts_epoch, 0);
    }
}
