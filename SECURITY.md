# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in **Qadar**, please do **not** open a
public GitHub issue with exploit details.

Instead, report it privately using **GitHub Private Vulnerability Reporting**
("Security" tab -> "Report a vulnerability") on
`https://github.com/ptimizeroracle/qadar`, or open a minimal issue requesting a
private security channel without disclosing exploit details.

## Supported Versions

| Version | Supported |
|---------|-----------|
| `0.2.x` | Yes |
| `< 0.2.0` (archived `archive/v1.3-toolguard-qadar`) | No |

## Security Model & Verified Invariants

Qadar v0.2 enforces **Proof-Carrying Agent Actions (PCAA v0.1)** at the
**receiving effect server** rather than trusting the LLM, its context window,
its compaction summary, or caller-side proxies.

### Core Guarantees

1. **Zero-`unsafe` verification core:** `qadar-core` compiles with
   `#![forbid(unsafe_code)]` across native Rust, Python PyO3 (`abi3`), and
   WebAssembly (`wasm32-unknown-unknown`).
2. **Strict cryptographic verification:**
   - **Ed25519:** rejects small-order weak public keys (`VerifyingKey::is_weak()`)
     and verifies exclusively via `ed25519_dalek::VerifyingKey::verify_strict`.
   - **WebAuthn P-256 (ES256):** enforces W3C WebAuthn Level 3 (§7.2) via a
     strict `WebAuthnPolicy` (`#[serde(deny_unknown_fields)]`), constant-time
     `rpIdHash` and `challenge` checks (`subtle::ConstantTimeEq`), exact
     `(scheme, host, port)` origin matching, label-boundary subdomain checks,
     default-rejected `crossOrigin`/`topOrigin`, `UP`/`UV`/`BE`/`BS` flag checks,
     and post-signature `signCount` clone detection (§7.2 step 20 before step 21).
   - **Key pinning & rotation:** exact `<issuer>#<kid>` lookup in
     `trusted_issuers` with zero silent fallback when `kid` is present.
3. **Fail-closed admission & CWE-915 clamping:** Any missing policy, unknown
   issuer, invalid/expired/replayed attestation, or mismatched `state_hash` /
   `action_hash` fails closed. Untrusted `context_events` are clamped via
   `clamp_context_trust_tier` and can never satisfy `require_verified_sig`.
4. **Formally verified temporal kernel:** `5 / 5` Kani CBMC harnesses run live
   in CI (`scripts/kani_gate.py verify` + KaPilot `--cfg vacuity_probe` gate),
   proving fail-closed capacity overflow, entity non-interference, biconditional
   admission + CWE-915 clamping, bounded `k <= 6` equivalence to an independent
   quantifier oracle (Proof Class 2), and one-step code-to-recurrence
   faithfulness + zero stale slot state (Proof Class 1).
5. **Crash-durable replay protection:** `SQLiteNonceStore` runs SQLite with
   `PRAGMA journal_mode=WAL`, `synchronous=FULL`, `BEGIN IMMEDIATE`, and atomic
   `INSERT ... ON CONFLICT(issuer, nonce) DO NOTHING`.

### Out of Scope / Explicit Non-Goals

- **Compromised receiving host:** Root access on the receiving effect server
  allows modifying binaries, pinned keys, or SQLite replay state.
- **Compromised upstream issuer key:** If a pinned issuer's signing key leaks,
  revoke that `<issuer>#<kid>` entry on receivers immediately.
- **Offline unsigned trace mode (`qadar check`):** Replaying unsigned Claude
  Code JSONL or OTLP logs is a deterministic CI linter, not a cryptographic
  trust boundary.
- **Social engineering of human approvers:** If an authorized human signs a
  malicious payload with their Touch ID / WebAuthn passkey, Qadar honors the
  valid hardware assertion.
- **Underlying elliptic-curve math:** Kani verifies the Qadar temporal and
  admission kernels, not the curve arithmetic inside `ed25519-dalek` or `p256`.

## What to Report

- Any bypass of Ed25519 or WebAuthn L3 §7.2 verification (`rpIdHash`, `origin`,
  `crossOrigin`, `topOrigin`, `UP`/`UV`/`BE`/`BS`, `signCount`, duplicate keys).
- Replay-protection bypasses or TOCTOU races in `SQLiteNonceStore` or `attest-cmd`.
- CWE-915 trust-tier escalation or `WebAuthnPolicy` fail-open parsing bugs.
- False accepts, silent entity eviction, or cross-entity leakage in the
  Past-Time FO-LTL monitor.
- Kani vacuity/soundness defects or FFI panics on untrusted JSON/hex input.
