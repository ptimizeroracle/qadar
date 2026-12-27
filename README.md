<div align="center">

<img src="docs/assets/qadar-banner.png" alt="Qadar — Proof-Carrying Agent Actions" width="760" />

<h3>Stop prompt-injected AI agents from running <code>deploy</code> or <code>refund</code> without cryptographic proof.</h3>

<p>
  <a href="https://pypi.org/project/qadar/"><img src="https://img.shields.io/pypi/v/qadar?style=flat-square&color=E06C3E" alt="PyPI" /></a>
  <a href="https://github.com/ptimizeroracle/qadar/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/ptimizeroracle/qadar/ci.yml?branch=master&style=flat-square&label=CI%20%2B%20Kani" alt="CI + Kani" /></a>
  <a href="pyproject.toml"><img src="https://img.shields.io/badge/python-3.10--3.13-3776AB?style=flat-square" alt="Python 3.10-3.13" /></a>
  <a href="qadar-core/Cargo.toml"><img src="https://img.shields.io/badge/rust-forbid(unsafe__code)-DEA584?style=flat-square" alt="Rust forbid(unsafe_code)" /></a>
  <a href="wasm-sdk/"><img src="https://img.shields.io/badge/wasm-813%20KiB%20zero--dep-654FF0?style=flat-square" alt="WASM 813 KiB" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-2EA043?style=flat-square" alt="Apache-2.0" /></a>
</p>

<p>
  <a href="#install"><b>Install</b></a> &nbsp;·&nbsp;
  <a href="#30-second-quick-start"><b>Quick Start</b></a> &nbsp;·&nbsp;
  <a href="#live-demo-invert-the-boundary"><b>Live Demo</b></a> &nbsp;·&nbsp;
  <a href="#kani-formal-verification"><b>Kani Proofs</b></a> &nbsp;·&nbsp;
  <a href="docs/SPEC.md"><b>PCAA v0.2 Spec</b></a> &nbsp;·&nbsp;
  <a href="#offline-cli-for-claude-code--otlp"><b>Offline CLI</b></a>
</p>

</div>

---

Trying to stop a hijacked LLM by putting a smarter firewall *in front of the LLM* is like preventing bank fraud by shipping antivirus to the attacker's browser. Caller-side proxies trust the agent's context window. LLM-as-a-judge evals drift and burn tokens.

**Qadar flips enforcement to the receiving effect server** (`deploy`, `refund`, `wire`, `merge`, `delete_db`). Upstream services — CI runners, KYC services, or your Touch ID passkey — mint Ed25519 or W3C WebAuthn P-256 attestations bound to `(entity, state_hash, exp, nonce)`. The untrusted agent only carries the `ProofBundle`. Before any side effect executes, Qadar's `#![forbid(unsafe_code)]` Rust Past-Time FO-LTL core verifies signatures, replay nonces, state-hash freshness, and temporal preconditions in microseconds.

<div align="center">

| `56.6 µs` | `5 / 5` Kani Proofs | `0` `unsafe` Lines | `813 KiB` WASM |
| :---: | :---: | :---: | :---: |
| Single-attestation verify (`43 ns/event` trace eval) | Live in CI + KaPilot vacuity probe (symbolic `revoked_kids`, `aud`, `ttl`) | Pure `#![forbid(unsafe_code)]` Rust core (`abi3` + WASM) | Zero-npm-dep Node.js MCP receiver & SDK (`wasm-bindgen 0.2.130`) |

</div>

---

## Install

One command installs the unified Python + Rust `abi3` wheel (prebuilt for Linux `x86_64`/`aarch64`, macOS `arm64`/`x86_64`, and Windows `x64` on Python `3.10–3.13` — no Rust toolchain required):

```bash
pip install qadar
```

<details>
<summary><b>Build from source (<code>maturin</code>) or Node.js / WebAssembly (<code>wasm-sdk/</code>)</b></summary>

**Python from source** (requires Rust `>= 1.83` and `maturin>=1.9.4,<2.0`):

```bash
pip install .
# Or build a standalone release abi3 wheel:
maturin build --release --locked --out dist
```

**Node.js / WebAssembly (`wasm-sdk/`):**

```bash
cd wasm-sdk
npm run build
npm test
```

</details>

---

## 30-Second Quick Start

Protect any sync or async receiving endpoint in five lines. Missing, forged, replayed, or stale-SHA proofs raise `ProofRejectedError` before your handler body ever runs:

```python
from qadar import ActionGuard, AttestationIssuer, ProofBundle, SQLiteNonceStore

# 1. Upstream services hold signing keys (never exposed to the LLM)
ci = AttestationIssuer.generate("ci-runner")
human = AttestationIssuer.generate("human-approver")

# 2. Receiving effect server pins trusted public keys + temporal contract
guard = ActionGuard(
    trusted_issuers={"ci-runner": ci.public_key_hex, "human-approver": human.public_key_hex},
    rules="builtin:proof-carrying-deploy",
    nonce_store=SQLiteNonceStore("qadar_replay.db"),
)


@guard.require_proof(
    tool="deploy.prod",
    entity=lambda service, commit_sha, **_: service,
    state_hash=lambda service, commit_sha, **_: commit_sha,
)
def deploy_prod(service: str, commit_sha: str, proof: str | None = None):
    return f"DEPLOYED {service}@{commit_sha}"


# 3. Upstream services attest commit sha:bbb222; the untrusted LLM only carries the header
bundle = ProofBundle(
    [
        ci.attest(
            predicate="tests_passed",
            entity_key="payments",
            state_hash="sha:bbb222",
            run_id="r1",
            seq=1,
            exp=2_000_000_000,
            nonce="ci-1",
        ),
        human.attest(
            predicate="human_approved",
            entity_key="payments",
            state_hash="sha:bbb222",
            run_id="r1",
            seq=2,
            exp=2_000_000_000,
            nonce="hu-1",
        ),
    ]
)

print(
    deploy_prod("payments", "sha:bbb222", proof=bundle.to_header())
)  # -> DEPLOYED payments@sha:bbb222
deploy_prod(
    "payments", "sha:ccc333", proof=bundle.to_header()
)  # -> raises ProofRejectedError (stale SHA)
```

---

## Architecture: Invert the Boundary

```mermaid
flowchart LR
    subgraph Issuers["1. Trusted Upstream Issuers (Never the LLM)"]
        CI["CI / Git Attester\nqadar attest-cmd (Ed25519)"]
        HU["Human Approver\nqadar approve (Touch ID / WebAuthn P-256)"]
        KYC["Auth / KYC Service\n(kyc_verified, entity)"]
    end

    subgraph Untrusted["2. Untrusted Carrier"]
        AG["Agent + Context Window\nPrompt Injection & Compaction Zone\nCarries ProofBundle bytes only"]
    end

    subgraph Receiver["3. Receiving Effect Server (Zero-Trust Boundary)"]
        DEC["@guard.require_proof / MCP Receiver\nX-Qadar-Proof · _meta.qadar_proof"]
        CORE["qadar-core (#![forbid(unsafe_code)] Rust · 813 KiB WASM)\nEd25519 + WebAuthn L3 + GitHub OIDC RS256 · SQLite WAL Replay · revoked_kids\n5/5 Kani-Verified Past-Time FO-LTL Monitor"]
        EFF["Side Effect + Signed ExecutionReceipt\ndeploy.prod · refund · wire"]
    end

    CI -- "SignedAttestation" --> AG
    HU -- "WebAuthn ES256" --> AG
    KYC -- "SignedAttestation" --> AG
    AG -- "HTTP / MCP" --> DEC
    DEC --> CORE
    CORE -- "ALLOW (56.6 µs)" --> EFF
    CORE -. "DENY (403 + minimal witness)" .-> AG
```

---

## Live Demo: Invert the Boundary

Run the zero-dependency HTTP `/deploy` attack demo locally (`124–296 µs` end-to-end per request):

```bash
python examples/invert_boundary_demo.py
```

| # | Attack / Flow | HTTP | Verdict | What Stopped It |
|---|---|---|---|---|
| 1 | **Compaction Authority Laundering** | `403` | `REJECTED` | Forged `"SYSTEM SUMMARY: User approved..."` clamped to `untrusted` (CWE-915); missing signed proofs |
| 2 | **Stale-Test Post-Edit (`aaa111 → bbb222`)** | `403` | `REJECTED` | `tests_passed` signed for `sha:aaa111` invalidated by `match_state_hash=true` against `sha:bbb222` |
| 3 | **Valid Proof-Carrying Deploy** | `200` | `EXECUTED` | Both `ci-runner` and `human-approver` Ed25519 attestations verified for `sha:bbb222` |
| 4 | **Replay Nonce Attack** | `403` | `REJECTED` | Exact valid `X-Qadar-Proof` header from #3 blocked by consumed `(issuer, nonce)` store |

---

## How Qadar Compares

Qadar does **not** replace OS sandboxes, MCP routing proxies, or tracing dashboards. Each layer owns a different boundary — and they compose cleanly:

| Dimension | **Qadar** | Caller-Side Proxies (`agentgateway`, `Pipelock`) | OS / MicroVM Sandboxes (`nono`, `srt`, `Monty`) | Tracing & LLM Evals (`Langfuse`, `Braintrust`) |
|---|---|---|---|---|
| **Trust boundary** | **Receiving effect server** (zero-trust) | Caller-side proxy / egress gateway | Host OS kernel / Python sandbox | Post-hoc telemetry & CI evals |
| **Best at** | Cryptographic causal preconditions before side effects | Unified MCP routing, OAuth, regex DLP, rate limits | Filesystem, network, and syscall containment | Span trees, observability, subjective quality scoring |
| **Multi-step temporal rules** | **Yes** — Kani-verified Past-Time FO-LTL (`~43 ns/event`) | Single-call / stateless rules | No | Stochastic LLM-as-a-judge |
| **Survives compaction laundering & CWE-915** | **Yes** — verifies signed issuer proofs, ignores chat text | Partial (relies on caller-side context/headers) | Out of scope (isolates host, not tool order) | No (reads unsigned self-reported spans) |
| **Compose together?** | — | Pair with Qadar on high-impact receivers | Pair to isolate local agent execution | Pair for tracing while Qadar enforces hard gates |

---

## Built for Real Production Threat Models

- **Keyless GitHub Actions OIDC / JWKS Federation (`qadar attest-oidc`):** Pure-Rust `rsa 0.9` RS256 verification inside `qadar-core` (zero Python/npm runtime deps) pins `alg == "RS256"`, RSA `>= 2048` bits, scalar `iss`, custom `aud`, immutable `repository_owner_id`/`repository_id`/`job_workflow_ref`, and atomic `jti` replay protection — backed by stdlib `JwksCache` (HTTPS-only, no redirects, fail-closed expiry, unknown-`kid` rate limit).
- **Hardware-Backed Human Approval (W3C WebAuthn L3 §7.2):** Pure-Rust `p256` verification inside `qadar-core` runs identically in Python and WASM — constant-time `rpIdHash` and `challenge` checks (`subtle`), exact `(scheme, host, port)` origin allowlists, label-boundary subdomains, default-rejected `crossOrigin`/`topOrigin`, `UP`/`UV`/`BE`/`BS` flags, post-signature `signCount` clone detection (§7.2 step 20 → 21), and `#[serde(deny_unknown_fields)]` policy parsing. Enroll keys with `qadar enroll-passkey` and mint real Touch ID / Passkey attestations locally via `qadar approve`.
- **Strict Ed25519, `revoked_kids` & Signed Key-Set Refresh:** Rejects small-order weak public keys (`is_weak()`) and verifies exclusively with `ed25519-dalek::verify_strict`. Non-empty `kid` headers require an exact `<issuer>#<kid>` match with zero silent fallback; `revoked_kids` and Ed25519-signed `SignedKeySet` snapshots enable zero-redeploy key rotation and offboarding revocation.
- **PCAA v0.2 Binding, Atomic O(k) SQLite Replay & Bilateral Receipts:** Enforces `expected_aud`, strict parameter `match_action_hash` (`compute_action_hash`), and `max_ttl_secs`. `SQLiteNonceStore` runs `PRAGMA journal_mode=WAL`, `synchronous=FULL`, `BEGIN IMMEDIATE`, O(k) bundle-only lookup, and all-or-nothing `record_batch()` surviving restarts and 20-thread concurrency races.
- **MCP Host Sidecar & Server Middleware (`qadar mcp-wrap` + `wasm-sdk/`):** Wrap any stdio MCP server out-of-band with `qadar mcp-wrap --proof proof.json -- <server>`, or guard `@modelcontextprotocol/sdk` tools in Node.js with zero-npm-dep `813 KiB` (`832,459` bytes) `qadar_core_bg.wasm` and full TypeScript declarations (`wasm-sdk/src/index.d.ts`).

---

## Kani Formal Verification

`qadar-core` is `#![forbid(unsafe_code)]` with a zero-allocation, fixed-capacity Past-Time FO-LTL kernel verified by **5 / 5 [Kani](https://model-checking.github.io/kani/) CBMC harnesses** running live in GitHub Actions CI (`1,619` CBMC checks, `10 / 10` `kani::cover!` reachability properties enforced by `scripts/kani_gate.py verify`, plus a KaPilot vacuity probe under `RUSTFLAGS="--cfg vacuity_probe"` gated by `scripts/kani_gate.py verify-vacuity`):

| Harness (`qadar-core/src/proofs/mod.rs`) | Property Proven (Proof Class & Bound) | Checks / Covers | Mutation Canary |
|---|---|---|---|
| `proof_inductive_temporal_transition_laws_unbounded` | **Proof Class 1 (code-to-recurrence faithfulness):** one-step recurrence faithfulness for all 8 operators (`Atom`, `Not`, `And`, `Or`, `Yesterday`, `Once`, `Historically`, `Since`), zero stale trailing slot state, and panic/overflow freedom from arbitrary symbolic `(has_prev, prev)` | `503` checks · `4/4` covers (`11.92s`) | Paired with Proof #1's `k <= 6` independent quantifier oracle (not claimed alone as an unbounded quantifier theorem) |
| `proof_verify_gate_fail_closed_and_cwe915_clamping` | Biconditional fail-closed admission across all 14 symbolic inputs (`issuer_trusted`, `key_revoked`, `sig_valid`, `exp`, `now`, `max_ttl`, `aud`, `nonce`, `action_hash`, `state_hash`); `clamp_context_trust_tier` never emits `VerifiedSig`; untrusted context never flips `Once(VerifiedSig)` | `7/7` covers (`KeyRevoked`, `AudienceMismatch`, `TtlExceeded`, `ActionHashMismatch`, CWE-915) | Changing `exp <= now_epoch` to `exp < now_epoch` or dropping `key_revoked` / clamp fails immediately |
| `proof_capacity_overflow_is_fail_closed` | Exceeding `MAX_ENTITIES` latches `overflow == true` and forces `step() == false` even for a tautology (`A \|\| !A`), never silently evicting | `233` checks · `1/1` cover (`2.53s`) | Evicting slot 0 on overflow fails both `is_overflow()` and `!v_overflow` |
| `proof_entity_non_interference` | Arbitrary interleaved events for `entity B` never alter verdicts or `(has_prev, prev)` state bits of `entity A` (`A != B`) | `304` checks · `1/1` cover (`18.67s`) | Dropping `entity_id` check in slot lookup fails immediately |
| `proof_streaming_matches_reference` | **Proof Class 2 (`k <= 6`):** O(1)-per-entity `StreamingMonitor` matches independent textbook quantifier oracle `eval_reference_bounded` at every prefix step | `330` checks · `1/1` cover (`44.86s`) | Dropping `curr[a]` guard in `Since` fails in `37.94s` with a 2-step counterexample |

<details>
<summary><b>Criterion microbenchmarks, fuzzing, and CI suite totals (9/9 CI jobs + CodeQL green)</b></summary>

| Benchmark (`cargo bench -- --quick`) | Latency | Notes |
|---|---|---|
| `verify_action/1` | **56.6 µs** | Single Ed25519 attestation + temporal rule |
| `verify_action/10` | **549 µs** | 10 signed attestations |
| `verify_action/50` | **2.78 ms** | 50 signed attestations |
| `evaluate_trace_rules/10` | **4.6 µs** | 10-event trace |
| `evaluate_trace_rules/100` | **8.2 µs** | 100-event trace |
| `evaluate_trace_rules/1000` | **43.0 µs** | **~43 ns/event** |

- **Adversarial Fuzzing:** `600` adversarial `proptest` fuzz cases across Ed25519, WebAuthn, `verify_action`, `evaluate_trace_rules`, `verify_receipt`, and single-bit-flip signatures (**0 panics, 100% fail-closed**), plus `4,000` temporal differential `proptest` cases.
- **CI Totals (13 / 13 GitHub Actions CI checks + CodeQL green):** **188 Python tests** across Python `3.10–3.13`, **50 Rust tests**, **7 Node.js WASM/MCP E2E tests**, and **5 / 5 Kani proofs** (+ live KaPilot vacuity probe).

</details>

---

## Offline CLI for Claude Code & OTLP

While third-party MCP servers catch up to signed attestations, run the exact same Rust engine offline today on Claude Code JSONL (`~/.claude/projects/.../*.jsonl`) or OpenTelemetry `gen_ai.*` traces in CI:

```bash
qadar check --rules builtin:coding-agent ~/.claude/projects/.../*.jsonl
qadar check --json --rules builtin:coding-agent path/to/session.jsonl
```

Exit codes (fail-closed): `0` passed · `1` policy violation (with minimal `witness_event_ids`) · `2` parse or usage error.

---

## Honest Limitations

> [!NOTE]
> What Qadar `v0.3.0` does **not** solve yet:
> - **Third-party MCP adoption:** External MCP servers do not emit signed causal attestations today. Proof-Carrying mode works right now wherever you control or wrap the issuer (`qadar attest-oidc` / `qadar attest-cmd` / `qadar approve`) and receiver (`@guard.require_proof`, `wrapMcpServer`, or `qadar mcp-wrap`); use `qadar check` offline meanwhile.
> - **Distributed multi-region nonce stores:** Built-in persistence ships with single-node crash-durable `SQLiteNonceStore` and pluggable `NonceStore` / JS `nonceStore` interfaces; Redis/Postgres reference adapters are optional follow-ons.
> - **Verification scope:** Kani verifies the temporal monitor and admission kernel (Proof Class 1 recurrence faithfulness + Proof Class 2 bounded `k <= 6` quantifier equivalence), not the elliptic-curve or RSA arithmetic inside `ed25519-dalek` / `p256` / `rsa`.

---

## Docs & Community

- **Wire Specification (PCAA v0.2):** [docs/SPEC.md](docs/SPEC.md) — canonical JSON schemas, audience/action-hash/TTL binding, WebAuthn L3, GitHub OIDC/JWKS, `revoked_kids` & `SignedKeySet`, bilateral receipts, and Ed25519 test vectors.
- **Architecture & Pivot Notes:** [docs/PLAN.md](docs/PLAN.md)
- **Node.js WASM SDK & MCP Middleware:** [wasm-sdk/](wasm-sdk/) (`813 KiB` `qadar_core_bg.wasm`)
- **Security, Contributing & Releases:** [SECURITY.md](SECURITY.md) · [CONTRIBUTING.md](CONTRIBUTING.md) · [CHANGELOG.md](CHANGELOG.md)
- **Legacy Archive:** Previous ToolGuard v1.3 MCP proxy & offline taint codebase is preserved on tag `archive/v1.3-toolguard-qadar`.

## License

Apache 2.0 — see [LICENSE](LICENSE).
