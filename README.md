# Qadar v0.2

**Invert the Boundary: Proof-Carrying Agent Actions + Kani-Verified Past-Time FO-LTL in `#![forbid(unsafe_code)]` Rust.**

Inline agent firewalls inspect one tool call at a time on the untrusted caller side. LLM-as-a-judge evals are slow, stochastic, and expensive. Qadar v0.2 moves enforcement to the **receiving effect server** (`deploy`, `refund`, `wire`, `merge`, `delete_db`): upstream services mint Ed25519-signed capability attestations, the untrusted LLM/harness only carries the `ProofBundle`, and a Kani-verified Rust Past-Time FO-LTL core verifies signatures, freshness, replay protection, state-hash binding, and temporal preconditions in **<300 µs** before any side effect executes.

The exact same Rust temporal engine also runs offline over Claude Code JSONL (`~/.claude/projects/.../*.jsonl`) and OpenTelemetry `gen_ai.*` traces for deterministic CI gates.

---

## Architecture

```mermaid
flowchart LR
    subgraph Issuers["Trusted Upstream Issuers (Ed25519 Keys)"]
        CI["CI Runner\n(tests_passed, sha)"]
        HU["Human Approver\n(human_approved, sha)"]
        KYC["Auth / KYC\n(kyc_verified, entity)"]
    end

    subgraph Untrusted["Untrusted Carrier (LLM / Agent Harness)"]
        AG["Agent + Context Window\n(Prompt Injection / Compaction Zone)\nCarries ProofBundle only"]
    end

    subgraph Receiver["Receiving Effect Server (Zero-Trust Boundary)"]
        DEC["@guard.require_proof(...)\nX-Qadar-Proof / _meta.qadar_proof"]
        CORE["qadar-core (#![forbid(unsafe_code)] Rust / WASM)\nEd25519 Strict Verify · Nonce Replay · CWE-915 Clamp\nKani-Verified Past-Time FO-LTL Monitor"]
        EFF["Side Effect\n(deploy.prod / refund / wire)"]
    end

    CI -- "SignedAttestation" --> AG
    HU -- "SignedAttestation" --> AG
    KYC -- "SignedAttestation" --> AG
    AG -- "HTTP X-Qadar-Proof\nor MCP _meta.qadar_proof" --> DEC
    DEC --> CORE
    CORE -- "ALLOW (<300 µs)" --> EFF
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

## Kani Formal Verification

`qadar-core` is `#![forbid(unsafe_code)]` with a zero-allocation, fixed-capacity Past-Time FO-LTL kernel verified by [Kani](https://model-checking.github.io/kani/) CBMC bounded model checking (`cargo kani --manifest-path qadar-core/Cargo.toml`), alongside a 4,000-case `proptest` differential suite (2,000 random multi-entity traces per property):

| Harness (`qadar-core/src/proofs/mod.rs`) | Property Proven | Unwind / Scope | Anti-Vacuity (`kani::cover!`) | Mutation Canary (Proof of Teeth) |
|---|---|---|---|---|
| `proof_streaming_matches_reference` | O(1)-per-entity `StreamingMonitor` matches textbook `eval_reference_bounded` at every prefix step across `Once`, `Historically`, `Yesterday`, `Since` | `unwind(8)`, traces `len 1..=6`, 4 symbolic formula DAGs | `trace_len == 6 && saw_true && saw_false` | Drop `slot.curr[a]` guard in `Since` → Kani fails with 2-step counterexample |
| `proof_entity_non_interference` | Arbitrary interleaved events for `entity B` never alter verdicts or internal `(has_prev, prev)` state bits of `entity A` (`A != B`) | `unwind(8)`, 4 symbolic rounds, all 4 formula DAGs | `saw_b_interleave && saw_a_flip` | Remove `entity_id` check in slot lookup → Kani fails immediately |
| `proof_capacity_overflow_is_fail_closed` | Exceeding `MAX_ENTITIES` latches `overflow == true` and forces `step() == false` even for a tautology (`A \|\| !A`), never silently evicting | `unwind(6)`, 3 distinct symbolic entities (`MAX_ENTITIES = 2`) | `monitor.is_overflow() && !v_overflow && !v_after` | Evict slot 0 on overflow → Kani fails on both `is_overflow()` and `!v_overflow` |
| `proof_verify_gate_fail_closed_and_cwe915_clamping` | `evaluate_attestation_admission` is strictly fail-closed & biconditional across all 9 symbolic inputs; `clamp_context_trust_tier` never emits `VerifiedSig`; neither rejected attestations nor untrusted context flip `Once(VerifiedSig)` | `unwind(6)`, all 9 symbolic admission inputs + all 4 `TrustTier` variants | 3 covers: admitted path, rejected path, and `VerifiedSig -> Untrusted` clamp | Change `exp <= now_epoch` to `exp < now_epoch` OR return `claimed` unclamped → Kani fails with counterexample |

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

- **Wire Specification (PCAA v0.1):** [docs/SPEC.md](docs/SPEC.md) — canonical `AttestationPayload`, HTTP `X-Qadar-Proof` & MCP `params._meta.qadar_proof` bindings, Past-Time FO-LTL model, fail-closed admission codes, and reproducible Ed25519 conformance vectors.
- **Architecture & Pivot Plan:** [docs/PLAN.md](docs/PLAN.md) — canonical 11-field Event IR, Rust/Python boundaries, and verification design.
- **Legacy Archive:** The previous ToolGuard v1.3 MCP proxy and offline taint-tracking codebase is preserved on git tag `archive/v1.3-toolguard-qadar` (`master`).

## License

Apache 2.0. See [LICENSE](LICENSE).
