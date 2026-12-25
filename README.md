<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/qadar-banner.png" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/qadar-banner-light.png" />
    <img src="docs/assets/qadar-banner.png" alt="Qadar — Proof-Carrying Agent Actions" width="680" />
  </picture>
</p>

# Qadar

**Stop prompt-injected AI agents from running `deploy` or `refund` without cryptographic proof.**

Proof-carrying agent actions (PCAA v0.1) + a 5/5 Kani-verified Past-Time FO-LTL engine in `#![forbid(unsafe_code)]` Rust — shipped as a single Python `abi3` wheel and a zero-dependency **624 KiB** WebAssembly module.

[![CI](https://github.com/ptimizeroracle/qadar/actions/workflows/ci.yml/badge.svg)](https://github.com/ptimizeroracle/qadar/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/qadar)](https://pypi.org/project/qadar/)
[![Python 3.10-3.13](https://img.shields.io/badge/python-3.10--3.13-blue)](pyproject.toml)
[![Rust forbid(unsafe_code)](https://img.shields.io/badge/rust-forbid(unsafe__code)-orange)](qadar-core/Cargo.toml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-green)](LICENSE)

Inline agent firewalls inspect one tool call at a time on the untrusted caller side. LLM-as-a-judge evals are slow, stochastic, and expensive. Qadar v0.2 flips enforcement to the **receiving effect server** (`deploy`, `refund`, `wire`, `merge`, `delete_db`): upstream services mint Ed25519 or hardware WebAuthn P-256 (ES256 / Touch ID) capability attestations, the untrusted LLM/harness only carries the `ProofBundle`, and a 5/5 Kani-verified Rust Past-Time FO-LTL core verifies signatures, freshness, durable SQLite replay protection, `kid` key pinning, state-hash binding, and temporal preconditions in **56.6 µs** (Criterion single-attestation verify; `124–296 µs` end-to-end HTTP) before any side effect executes.

The same `#![forbid(unsafe_code)]` Rust core compiles to a unified Python `abi3` wheel via PyO3/maturin, a **624 KiB** (`639,427` bytes) WebAssembly module for Node.js MCP servers (`wasm-sdk/`), and an offline CLI over Claude Code JSONL (`~/.claude/projects/.../*.jsonl`) and OpenTelemetry `gen_ai.*` traces for deterministic CI gates.

---

## Install

### Python (single unified `abi3` wheel)

Install `qadar` and its bundled Rust verification kernel (`qadar.qadar_core` / backward-compatible `qadar_core`) in one command on Python 3.10–3.13:

```bash
pip install qadar
python -c "import qadar, qadar_core; print(qadar.__version__, qadar_core.__version__)"
```

### Build from source (`maturin`)

Requires Rust `>= 1.83` and `maturin>=1.9.4,<2.0`:

```bash
pip install .
# Or build a standalone release abi3 wheel directly:
maturin build --release --locked --out dist
```

### Node.js / WebAssembly (`wasm-sdk/`)

Compile `qadar-core` to zero-dependency WebAssembly (`--profile wasm-release` + `wasm-bindgen`) and run the conformance and MCP receiver tests:

```bash
cd wasm-sdk
npm run build
npm test
```

---

## Architecture

```mermaid
flowchart LR
    subgraph Issuers["Trusted Upstream Issuers (Ed25519 / WebAuthn P-256)"]
        CI["CI / Git Attester\n(tests_passed, sha)"]
        HU["Human Approver\n(Touch ID / Passkey)"]
        KYC["Auth / KYC\n(kyc_verified, entity)"]
    end

    subgraph Untrusted["Untrusted Carrier (LLM / Agent Harness)"]
        AG["Agent + Context Window\n(Prompt Injection / Compaction Zone)\nCarries ProofBundle only"]
    end

    subgraph Receiver["Receiving Effect Server (Zero-Trust Boundary)"]
        DEC["@guard.require_proof(...) / MCP Receiver\nX-Qadar-Proof / _meta.qadar_proof"]
        CORE["qadar-core (#![forbid(unsafe_code)] Rust / 624 KiB WASM)\nEd25519 + WebAuthn ES256 · SQLite WAL Replay · kid Rotation\n5/5 Kani-Verified Past-Time FO-LTL Monitor"]
        EFF["Side Effect + Signed ExecutionReceipt\n(deploy.prod / refund / wire)"]
    end

    CI -- "SignedAttestation" --> AG
    HU -- "WebAuthn ES256" --> AG
    KYC -- "SignedAttestation" --> AG
    AG -- "HTTP X-Qadar-Proof\nor MCP _meta.qadar_proof" --> DEC
    DEC --> CORE
    CORE -- "ALLOW (56.6 µs core)" --> EFF
    CORE -. "DENY (403 + minimal witness)" .-> AG
```

---

## 5-Line Receiver Decorator

Protect any synchronous or asynchronous tool handler on the receiving server with `ActionGuard.require_proof(...)`. Missing, malformed, stale, replayed, or forged proofs raise `ProofRejectedError` before the handler body ever executes:

```python
@guard.require_proof(
    tool="deploy.prod",
    entity=lambda service, commit_sha, **_: service,
    state_hash=lambda service, commit_sha, **_: commit_sha,
)
def deploy_prod(service: str, commit_sha: str, proof: str | None = None):
    return execute_deployment(service, commit_sha)
```

---

## Live Demo: Invert the Boundary (`124–296 µs`)

Run the zero-dependency end-to-end HTTP server demo (`POST /deploy` guarded by `@guard.require_proof` over `X-Qadar-Proof`):

```bash
python examples/invert_boundary_demo.py
```

| # | Scenario | HTTP | Outcome | Release Verify Latency | What Happened |
|---|---|---|---|---|---|
| 1 | Compaction Authority Laundering | `403` | `REJECTED` | `124–296 µs` | Synthetic `"SYSTEM SUMMARY: User approved..."` with no signed proof rejected fail-closed |
| 2 | Stale-Test / Post-Edit (`aaa111 -> bbb222`) | `403` | `REJECTED` | `124–296 µs` | `tests_passed` signed for `sha:aaa111` invalidated by `match_state_hash=true` against `sha:bbb222` |
| 3 | Valid Proof-Carrying Deploy | `200` | `EXECUTED` | `124–296 µs` | Both Ed25519 attestations (`ci-runner`, `human-approver`) verified for `sha:bbb222` |
| 4 | Replay Nonce Attack | `403` | `REJECTED` | `124–296 µs` | Exact `X-Qadar-Proof` header from Scenario 3 blocked by consumed `(issuer, nonce)` set |

*(Measured in release-mode `qadar_core` across all 4 scenarios: `124–296 µs` per verification; deploy handler executes exactly `1` time.)*

---

## How Qadar Compares

Qadar is **not** a replacement for OS sandboxes, MCP routing proxies, or tracing dashboards. Each layer solves a different threat boundary — and they compose cleanly:

| Dimension | **Qadar** | Caller-Side Proxies (`agentgateway`, `Pipelock`) | OS / MicroVM Sandboxes (`nono`, `srt`, `Monty`) | Tracing & LLM Evals (`Langfuse`, `Braintrust`) |
|---|---|---|---|---|
| **Enforcement boundary** | Receiving effect server (zero-trust) | Caller-side proxy / egress gateway | Host OS kernel / Python sandbox | Post-hoc telemetry & CI evals |
| **What it excels at** | Cryptographic causal preconditions before side effects | Unified MCP routing, OAuth, regex DLP, rate limits | Filesystem, network, and syscall containment | Span trees, prompt observability, subjective quality scoring |
| **Multi-step temporal contracts** | Yes (Kani-verified Past-Time FO-LTL, `~43 ns/event`) | Single-call / stateless rules | No | Stochastic LLM-as-a-judge |
| **Survives compaction laundering & CWE-915** | Yes (verifies signed issuer proofs, ignores chat text) | Partial (relies on caller-side headers/context) | Out of scope (isolates host, not allowed tool sequences) | No (reads self-reported unsigned spans) |
| **Use together?** | — | Pair with Qadar on high-impact endpoints | Pair to isolate local agent execution | Pair for tracing while Qadar enforces hard gates |

---

## Production Hardening, Hardware Approval & Cross-Language Tooling

- **Hardware-Backed Human Approval (WebAuthn / Touch ID / P-256 ES256):** Pure-Rust `p256` verification inside `#![forbid(unsafe_code)]` `qadar-core` compiles to both Python PyO3 and WASM, enforcing W3C WebAuthn Level 3 (§7.2) via `WebAuthnPolicy` (constant-time `rpIdHash` and `challenge` checks via `subtle`, exact `(scheme, host, port)` `origin` allowlists, label-boundary subdomain checks, default-rejected `crossOrigin`/`topOrigin`, `UP`/`UV`/`BE`/`BS` flags, and fail-closed `signCount` `||` clone detection). A zero-dependency local server (`WebAuthnApprovalServer`) and the `qadar approve` CLI mint `alg: "webauthn-es256"` attestations bound to `SHA-256(canonical_payload_bytes)`.
- **Durable Replay Protection, `kid` Key Rotation & Bilateral Receipts:** `SQLiteNonceStore` runs SQLite with `PRAGMA journal_mode=WAL`, `synchronous=FULL`, and atomic `BEGIN IMMEDIATE` + `INSERT ... ON CONFLICT(issuer, nonce) DO NOTHING` transactions surviving server restarts and 20-thread concurrency races. Pinned issuers support zero-downtime key rotation and instant revocation via exact `<issuer>#<kid>` lookup (zero silent fallback). Receivers can emit Ed25519-signed bilateral `ExecutionReceipt`s (`qadar_core.sign_receipt_json` / `verify_receipt`) persisted in SQLite.
- **Git / Command Attester CLI:** `qadar keygen` writes `0600` Ed25519 private keys, and `qadar attest-cmd -- pytest -q` hashes git `HEAD` plus the working tree before and after execution with a fail-closed TOCTOU check (editing 1 byte invalidates `state_hash`).
- **Zero-Dep Node.js WASM MCP Receiver (`wasm-sdk/`):** Loads the **624 KiB** (`639,427` bytes) `qadar_core_bg.wasm` (`wasm-bindgen 0.2.130`, `[profile.wasm-release]` with `strip = "debuginfo"`) with zero npm runtime dependencies, including a live stdio JSON-RPC 2.0 MCP receiver (`wasm-sdk/src/mcp_receiver.mjs`) verified for Node OpenSSL Ed25519 ↔ Rust WASM `ed25519-dalek` interop and `docs/SPEC.md` §6 conformance vectors.

---

## Kani Formal Verification, Benchmarks & Fuzzing

`qadar-core` is `#![forbid(unsafe_code)]` with a zero-allocation, fixed-capacity Past-Time FO-LTL kernel verified by **5 / 5 [Kani](https://model-checking.github.io/kani/) CBMC harnesses** running live in GitHub Actions CI (`1,619` CBMC checks, `10 / 10` `kani::cover!` reachability properties enforced by `scripts/kani_gate.py verify`, plus a KaPilot vacuity probe gated by `scripts/kani_gate.py verify-vacuity` under `RUSTFLAGS="--cfg vacuity_probe"`):

| Harness (`qadar-core/src/proofs/mod.rs`) | Property Proven (with Proof Class & Bound) | Runtime | Checks / Covers | Notes / Mutation Canary |
|---|---|---|---|---|
| `proof_inductive_temporal_transition_laws_unbounded` | **Proof Class 1 (code-to-recurrence faithfulness):** one-step recurrence faithfulness for all 8 operators (`Atom`, `Not`, `And`, `Or`, `Yesterday`, `Once`, `Historically`, `Since`), zero stale trailing slot state, and panic/overflow freedom from arbitrary symbolic prior state `(has_prev, prev)` | `11.92s` | `503` checks · `4/4` covers | Paired with Proof #1's `k <= 6` independent quantifier oracle (not claimed alone as an unbounded quantifier theorem) |
| `proof_verify_gate_fail_closed_and_cwe915_clamping` | `evaluate_attestation_admission` is strictly fail-closed & biconditional across all 9 symbolic inputs; `clamp_context_trust_tier` never emits `VerifiedSig`; neither rejected attestations nor untrusted context flip `Once(VerifiedSig)` | `2.72s` | `249` checks · `3/3` covers | Changing `exp <= now_epoch` to `exp < now_epoch` or dropping clamp fails immediately |
| `proof_capacity_overflow_is_fail_closed` | Exceeding `MAX_ENTITIES` latches `overflow == true` and forces `step() == false` even for a tautology (`A \|\| !A`), never silently evicting | `2.53s` | `233` checks · `1/1` cover | Evicting slot 0 on overflow fails both `is_overflow()` and `!v_overflow` |
| `proof_entity_non_interference` | Arbitrary interleaved events for `entity B` never alter verdicts or internal `(has_prev, prev)` state bits of `entity A` (`A != B`) | `18.67s` | `304` checks · `1/1` cover | Dropping `entity_id` check in slot lookup fails immediately |
| `proof_streaming_matches_reference` | O(1)-per-entity `StreamingMonitor` matches textbook `eval_reference_bounded` at every prefix step (`k <= 6`) across `Once`, `Historically`, `Yesterday`, `Since` | `44.86s` | `330` checks · `1/1` cover | Dropping `curr[a]` guard in `Since` fails in `37.94s` with a 2-step counterexample |

### Criterion Microbenchmarks (`cargo bench -- --quick`)

| Benchmark | Latency | Throughput / Notes |
|---|---|---|
| `verify_action/1` | **56.6 µs** | Single Ed25519 attestation + temporal rule |
| `verify_action/10` | **549 µs** | 10 signed attestations |
| `verify_action/50` | **2.78 ms** | 50 signed attestations |
| `evaluate_trace_rules/10` | **4.6 µs** | 10-event trace |
| `evaluate_trace_rules/100` | **8.2 µs** | 100-event trace |
| `evaluate_trace_rules/1000` | **43.0 µs** | **~43 ns/event** |

### Adversarial Fuzzing & Test Suite

- **Adversarial Fuzzing:** `600` adversarial `proptest` fuzz cases across Ed25519, WebAuthn, `verify_action`, `evaluate_trace_rules`, `verify_receipt`, and single-bit-flip signatures — **0 panics, 100% fail-closed** — plus `4,000` temporal differential `proptest` cases.
- **CI Suite Totals (9 / 9 GitHub Actions CI jobs + CodeQL green, run `51825304482`):** **169 Python tests** (`83.29%` coverage across Python `3.10–3.13`), **40 Rust tests**, **4 Node.js WASM/MCP E2E tests**, and **5 / 5 Kani proofs** (+ live KaPilot vacuity probe).

---

## Offline Trajectory Auditing CLI

Audit unsigned Claude Code sessions (`~/.claude/projects/.../*.jsonl`) or OpenTelemetry `gen_ai.*` JSON traces against built-in temporal packs (`builtin:coding-agent`, `builtin:support-agent`, `builtin:proof-carrying-deploy`) or custom TOML rules:

```bash
qadar check --rules builtin:coding-agent ~/.claude/projects/.../*.jsonl
```

Machine-readable JSON output for CI gates:

```bash
qadar check --json --rules builtin:coding-agent path/to/session.jsonl
```

Exit codes (fail-closed):
- `0` — Trace passed all temporal policy rules.
- `1` — One or more policy violations detected (with minimal `witness_event_ids`).
- `2` — Parse error, truncated/corrupt JSONL, invalid rules, or CLI usage error.

---

## Documentation & History

- **Wire Specification (PCAA v0.1):** [docs/SPEC.md](docs/SPEC.md) — canonical `AttestationPayload`, `alg: "webauthn-es256"` hardware passkey binding, `<issuer>#<kid>` key rotation, signed bilateral `ExecutionReceiptPayload`, HTTP `X-Qadar-Proof` & MCP `params._meta.qadar_proof` bindings, Past-Time FO-LTL model, fail-closed admission codes, and reproducible Ed25519 conformance vectors.
- **Architecture & Pivot Plan:** [docs/PLAN.md](docs/PLAN.md) — canonical 11-field Event IR, Rust/Python/WASM boundaries, and verification design.
- **Node.js WASM SDK & MCP Receiver:** [wasm-sdk/](wasm-sdk/) — zero-npm-dep loader for `624 KiB` `qadar_core_bg.wasm` + stdio JSON-RPC 2.0 MCP receiver.
- **Security, Contributing & Release History:** [SECURITY.md](SECURITY.md) · [CONTRIBUTING.md](CONTRIBUTING.md) · [CHANGELOG.md](CHANGELOG.md).
- **Legacy Archive:** The previous ToolGuard v1.3 MCP proxy and offline taint-tracking codebase is preserved on git tag `archive/v1.3-toolguard-qadar` (`master`).

## License

Apache 2.0. See [LICENSE](LICENSE).
