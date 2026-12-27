# Changelog

All notable changes to **Qadar** are documented in this file.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [0.3.0] - 2026-12-27

Production-ready **PCAA v0.2** hardening, zero-config MCP host/server tooling,
and keyless GitHub Actions OIDC/JWKS issuer federation with dynamic key
revocation across Rust, Python, and WebAssembly.

### Added
- **Keyless GitHub Actions OIDC / JWKS issuer federation (`#42`, PR `#48`):**
  - Pure-Rust `#![forbid(unsafe_code)]` RS256 OIDC/JWKS verifier (`qadar-core/src/oidc.rs`,
    `rsa 0.9`) compiled identically into native Rust, CPython `abi3` wheels (zero new
    Python runtime dependencies), and zero-dependency WebAssembly (`wasm-sdk`).
  - Fail-closed defenses: 8 KiB raw JWT cap, 3-part base64url-no-pad split (rejects
    JWE & `zip`/`enc`), duplicate JSON key rejection, server-pinned `alg == "RS256"`
    only, unconditional rejection of `jku`/`x5u`/`jwk`, strict `kid` regex, RSA
    modulus `>= 2048` bits, scalar `iss` (`CVE-2025-30144`), immutable
    `repository_owner_id`/`repository_id`/`sub` pinning, typestate `VerifiedOidcClaims`,
    atomic `jti` replay consumption, and zero raw JWT interpolation in errors.
  - Stdlib-only `JwksCache` (`qadar/oidc.py`) with `https://` pinning, no-redirect
    enforcement, `Cache-Control: max-age` TTL, fail-closed expired cache, and
    rate-limited unknown-`kid` refetch (`CVE-2026-48524`), plus `qadar attest-oidc` CLI.
- **Explicit key revocation & signed dynamic key-set refresh (`#42`, PR `#48`):**
  - Added `revoked_kids` and `AdmissionRejection::KeyRevoked` (`"key_revoked"`)
    across `qadar-core`, `ActionGuard`, `QadarWasmGuard`, and Kani Proof #4.
  - Added Ed25519-signed `SignedKeySet` (`qadar/v1/keyset\0`, `verify_strict` +
    `is_weak()`, fail-closed expiry, monotonic per-authority `seq`) for zero-redeploy
    key rotation and offboarding revocation.
- **MCP host sidecar & server SDK middleware (`#41`, PR `#47`):**
  - Added `qadar mcp-wrap` zero-dep stdio MCP sidecar proxy injecting
    `params._meta.qadar_proof` out-of-band (supports line-delimited JSON-RPC,
    `Content-Length:` framing, batch arrays, and dynamic proof reload).
  - Added `@modelcontextprotocol/sdk` middleware (`guardMcpToolHandler`,
    `wrapMcpServer`, `ProofRejectedError`), cross-runtime `computeActionHash()`,
    and full TypeScript declarations (`wasm-sdk/src/index.d.ts`).
- **PCAA v0.2 audience binding, strict `action_hash`, TTL cap, O(k) atomic store & CLI UX (`#44`, PR `#46`):**
  - Added `aud` / `expected_aud`, `match_action_hash` + `builtin:proof-carrying-refund`,
    `max_ttl_secs`, O(k) bundle-only nonce pre-check + atomic `record_batch()`,
    `compute_action_hash()`, `qadar enroll-passkey`, and `examples/refund_approval_demo.py`.

## [0.2.0] - 2026-12-25

Complete architectural pivot from caller-side MCP proxy / offline taint tracking
(archived on git tag `archive/v1.3-toolguard-qadar`) to receiver-side
**Proof-Carrying Agent Actions (PCAA v0.1)** and a formally verified Past-Time
FO-LTL kernel in `#![forbid(unsafe_code)]` Rust.

### Added
- **Unified `maturin` Python + Rust `abi3` wheel (`pyproject.toml`):** Single
  `pip install qadar` distribution bundling `qadar.qadar_core` (with backward-compatible
  `qadar_core` shim and PEP 561 `py.typed` / `.pyi` stubs) for Python `3.10–3.13`.
- **Receiver-side PCAA v0.1 verifier (`qadar-core` + `qadar.pca`):**
  - `@guard.require_proof(...)` decorator for sync and async endpoints (`X-Qadar-Proof`
    HTTP header and `params._meta.qadar_proof` MCP carrier).
  - Strict Ed25519 verification (`ed25519-dalek` `is_weak()` rejection + `verify_strict`).
  - W3C WebAuthn Level 3 (§7.2) P-256 (ES256) verification with `WebAuthnPolicy`
    (`#[serde(deny_unknown_fields)]`, `subtle::ConstantTimeEq` for `rpIdHash` and
    `challenge`, exact `(scheme, host, port)` origin allowlists, label-boundary
    subdomains, default-rejected `crossOrigin`/`topOrigin`, `UP`/`UV`/`BE`/`BS`
    flags, and post-signature `signCount` clone detection).
  - Exact `<issuer>#<kid>` key rotation/revocation (zero silent fallback) and
    Ed25519-signed bilateral `ExecutionReceipt`s.
  - Crash-durable `SQLiteNonceStore` (`WAL`, `synchronous=FULL`, `BEGIN IMMEDIATE`,
    `INSERT ... ON CONFLICT(issuer, nonce) DO NOTHING`).
- **Past-Time FO-LTL temporal engine & Kani formal verification:**
  - Zero-allocation fixed-capacity `StreamingMonitor` (`Atom`, `Not`, `And`, `Or`,
    `Yesterday`, `Once`, `Historically`, `Since`) with fail-closed capacity latching
    and minimal violation witness extraction.
  - 5 live Kani CBMC harnesses in CI enforced by `scripts/kani_gate.py` (cover
    reachability + KaPilot `--cfg vacuity_probe` non-vacuity gate).
- **CLI & Hardware Approval Tooling (`qadar`):**
  - `qadar check` offline deterministic trajectory auditor for Claude Code JSONL and
    OTLP `gen_ai.*` traces.
  - `qadar keygen`, `qadar attest-cmd` (git `HEAD` + working-tree TOCTOU hashing),
    and `qadar approve` (zero-dep local Touch ID / WebAuthn approval server).
- **Zero-dependency Node.js WASM SDK (`wasm-sdk/`):** `qadar_core_bg.wasm`
  (`wasm-bindgen 0.2.130`, `[profile.wasm-release]` with `strip = "debuginfo"`)
  plus a live stdio JSON-RPC 2.0 MCP receiver (`wasm-sdk/src/mcp_receiver.mjs`).
- **Hardened Release Pipeline (`.github/workflows/release.yml`):** Multi-OS `abi3`
  wheels (Linux `manylinux_2014` x86_64/aarch64 with `GNU_STACK` check, macOS
  arm64/x86_64, Windows x64, `sdist`), out-of-tree clean-venv smoke tests
  (`Python 3.10/3.12/3.13`), SHA-pinned GitHub Actions, and job-scoped PyPI OIDC
  Trusted Publishing.
