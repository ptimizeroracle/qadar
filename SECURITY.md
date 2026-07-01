# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in ToolGuard, please do **not**
open a public issue. Instead, report it privately to the maintainers by
opening a GitHub issue with minimal details and requesting a private
channel for follow-up.

## Supported Versions

| Version | Supported          |
|---------|--------------------|
| 0.2.x   | :white_check_mark: |
| 0.1.x   | :x:                |

## Security Model

ToolGuard is a **governance sidecar** — it sits between an agent runtime
and its tool servers and intercepts tool-calls before execution. Its
security properties depend on correct deployment:

### Invariants (design guarantees)

1. **Fail-closed by default.** If ToolGuard cannot confidently parse and
   classify a tool-call, it returns DENY. A governance tool that fails
   open is worse than useless.

2. **Out-of-process enforcement.** ToolGuard runs as a separate process,
   so a compromised agent runtime cannot bypass it by patching in-process
   import hooks or modifying the policy module.

3. **Deterministic classification.** The risk classifier is pure function
   (no ML, no randomness, no network calls). Same input always produces
   the same output — no classifier drift can silently start allowing
   previously-blocked calls.

4. **Tamper-evident ledger.** Every decision is written to an append-only
   JSONL file with a SHA-256 Merkle-Damgård hash chain. Mutating any
   record invalidates all subsequent records. Run `toolguard verify-ledger`
   to audit the chain.

### What ToolGuard does NOT protect against

- **Compromised deployment environment.** If an attacker has root access
  to the host running ToolGuard, they can modify the binary, policy
  files, or ledger.
- **Side-channel data exfiltration.** ToolGuard cannot detect data leaving
  through channels it doesn't intercept (e.g., an agent writing secrets
  into a response that is later read by an unguarded tool).
- **Social engineering.** If a human approves a destructive action
  presented by the WebhookApproval broker, ToolGuard honours that
  decision.
- **Policy misconfiguration.** A policy that allows `rm -rf` would let
  it through. The default policy blocks all destructive, credential-touching,
  and exfiltration calls.

## What to Report

- Vulnerabilities that allow bypassing the governance pipeline
- Vulnerabilities in the hash-chain ledger (e.g., a way to mutate
  records without detection)
- Vulnerabilities in the MCP proxy that allow callers to evade
  interception
- Vulnerabilities in the Rego/OPA evaluation path
- Vulnerabilities in the multi-schema normalization (e.g., an input
  that should be blocked but is classified as READ_ONLY)

## What NOT to Report as Security Issues

- Policy configuration questions (use GitHub Discussions)
- Feature requests for additional risk patterns (open an issue)
- False positives (a call wrongly classified as DESTRUCTIVE) —
  these are bugs, not security vulnerabilities; open a regular issue
