"""Qadar — deterministic Past-Time FO-LTL verifier for AI agent trajectories."""

from qadar.attester import AttestCommandResult, attest_command, compute_git_tree_hash
from qadar.checker import CheckResult, RuleViolation, check_events, check_file
from qadar.domain import Finding, Tier, ToolCallEvent
from qadar.dsl import BUILTIN_PACKS, compile_rules_toml, resolve_rules
from qadar.ir import (
    CanonicalEvent,
    TraceParseError,
    load_trace,
    parse_claude_jsonl,
    parse_otlp_json,
)
from qadar.monitor import (
    AuthBeforeActionMonitor,
    ContractMonitor,
    LogBeforeDestructiveMonitor,
    MonitorSet,
    NoActAfterFailureMonitor,
    Violation,
)
from qadar.oidc import (
    GITHUB_JWKS_URL,
    GITHUB_OIDC_ISS,
    GithubOidcPolicy,
    JwksCache,
    JwksFetchError,
    build_oidc_attestation,
    fetch_github_actions_oidc_jwt,
    sign_key_set,
    verify_oidc_jwt,
    verify_signed_key_set,
)
from qadar.pca import (
    ActionGuard,
    AttestationIssuer,
    ProofBundle,
    ProofRejectedError,
    RejectedAttestation,
    Verdict,
    compute_action_hash,
    verify_receipt,
)
from qadar.store import (
    InMemoryNonceStore,
    NonceStore,
    PostgresNonceStore,
    RedisNonceStore,
    SQLiteNonceStore,
)
from qadar.webauthn import (
    WebAuthnApprovalServer,
    WebAuthnPolicy,
    compute_webauthn_challenge,
    verify_webauthn,
)

__version__ = "0.3.0"

__all__ = [
    "BUILTIN_PACKS",
    "GITHUB_JWKS_URL",
    "GITHUB_OIDC_ISS",
    "ActionGuard",
    "AttestCommandResult",
    "AttestationIssuer",
    "AuthBeforeActionMonitor",
    "CanonicalEvent",
    "CheckResult",
    "ContractMonitor",
    "Finding",
    "GithubOidcPolicy",
    "InMemoryNonceStore",
    "JwksCache",
    "JwksFetchError",
    "LogBeforeDestructiveMonitor",
    "MonitorSet",
    "NoActAfterFailureMonitor",
    "NonceStore",
    "PostgresNonceStore",
    "ProofBundle",
    "ProofRejectedError",
    "RedisNonceStore",
    "RejectedAttestation",
    "RuleViolation",
    "SQLiteNonceStore",
    "Tier",
    "ToolCallEvent",
    "TraceParseError",
    "Verdict",
    "Violation",
    "WebAuthnApprovalServer",
    "WebAuthnPolicy",
    "__version__",
    "attest_command",
    "build_oidc_attestation",
    "check_events",
    "check_file",
    "compile_rules_toml",
    "compute_action_hash",
    "compute_git_tree_hash",
    "compute_webauthn_challenge",
    "fetch_github_actions_oidc_jwt",
    "load_trace",
    "parse_claude_jsonl",
    "parse_otlp_json",
    "resolve_rules",
    "sign_key_set",
    "verify_oidc_jwt",
    "verify_receipt",
    "verify_signed_key_set",
    "verify_webauthn",
]
