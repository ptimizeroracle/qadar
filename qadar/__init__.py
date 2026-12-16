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
from qadar.pca import (
    ActionGuard,
    AttestationIssuer,
    ProofBundle,
    ProofRejectedError,
    RejectedAttestation,
    Verdict,
)

__version__ = "0.2.0.dev0"

__all__ = [
    "BUILTIN_PACKS",
    "ActionGuard",
    "AttestCommandResult",
    "AttestationIssuer",
    "AuthBeforeActionMonitor",
    "CanonicalEvent",
    "CheckResult",
    "ContractMonitor",
    "Finding",
    "LogBeforeDestructiveMonitor",
    "MonitorSet",
    "NoActAfterFailureMonitor",
    "ProofBundle",
    "ProofRejectedError",
    "RejectedAttestation",
    "RuleViolation",
    "Tier",
    "ToolCallEvent",
    "TraceParseError",
    "Verdict",
    "Violation",
    "__version__",
    "attest_command",
    "check_events",
    "check_file",
    "compile_rules_toml",
    "compute_git_tree_hash",
    "load_trace",
    "parse_claude_jsonl",
    "parse_otlp_json",
    "resolve_rules",
]
