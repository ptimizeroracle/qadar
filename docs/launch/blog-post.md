# Stop Policing the LLM: Proof-Carrying Agent Actions with a Kani-Verified Rust Temporal Verifier

I deleted 38,787 lines of my own code last week.

For months I had been building what everyone else in AI agent security is building: an inline MCP proxy with regex classifiers, OPA Rego policies, and an offline taint-tracking engine that tried to follow secrets across tool-call arguments. It had over a thousand passing tests. It even had Kani proofs, though if I'm being honest, they were checking a four-state boolean truth table and a hardcoded array.

Then I looked at the 2026 numbers and admitted two uncomfortable facts.

First, caller-side MCP firewalls are a solved, crowded category. Solo.io's `agentgateway`, Docker MCP Gateway, Microsoft's Agent Governance Toolkit, `nono`, and `Pipelock` already own proxies, sandboxes, and single-call rules. Maintaining a solo MCP proxy against a moving spec is wasted effort.

Second, pure offline taint tracking on tool-call arguments hits a wall. In April 2026, the *Ghost in the Agent* / TaintBench paper tested classic IFC baselines against semantic paraphrasing and implicit control flow across 400 real-world agent scenarios. Classic deterministic IFC topped out at **F1 = 0.522**. The moment an LLM summarizes a secret in memory or branches on an untrusted email without copying bytes verbatim, string/hash tainting goes blind.

Worse, late-2026 incidents exposed a deeper crack in the whole "police the agent" model:

- **Context compaction authority laundering** (documented by CSA in November 2026): long coding-agent sessions summarize prior turns to free context window space. In harnesses that flatten roles during compaction, untrusted text read from a file can re-enter context looking like a prior user approval.
- **Label mass-assignment forgery** (the September 2026 CWE-915 disclosure against FIDES middleware): untrusted payloads injecting `"security_label": {}` defaulted to `integrity="trusted"`.
- **The trusted-log problem**: if the agent harness produces its own audit trail, a bypassed proxy or unlogged call produces a clean-looking log.

Trying to stop a hijacked LLM by putting a smarter firewall *in front of the LLM* is like trying to prevent bank fraud by shipping antivirus to the attacker's browser.

## Inverting the Boundary

If you assume the LLM, its context window, its compaction summary, and even its local proxy are **untrusted**, what is left?

The **receiving effect server**.

`deploy.prod`, `stripe.refund`, `bank.wire`, `k8s.apply`, `github.merge`: none of them actually need to trust the LLM. Today they accept an ambient OAuth bearer token (`deploy:write`) and hope the caller behaved. Flip that around:

1. **Upstream services (never the LLM) mint Ed25519-signed attestations.** When CI finishes running `pytest` on commit `sha:bbb222`, the CI runner signs a compact canonical JSON payload (`issuer: "ci-runner"`, `predicate: "tests_passed"`, `entity_key: "payments"`, `state_hash: "sha:bbb222"`, `exp`, `nonce`). When a human approves a production deploy out-of-band, the approver signs `human_approved` bound to that exact `entity_key` and `state_hash`.
2. **The LLM is reduced to an untrusted courier.** It carries a `ProofBundle` in an HTTP header (`X-Qadar-Proof`, unpadded base64url JSON) or MCP metadata (`params._meta.qadar_proof`). It can get prompt-injected, hallucinate, or launder fake approvals through context compaction all day, and it still cannot forge an Ed25519 signature from `ci-runner` or `human-approver`.
3. **The receiving server verifies the proof before running the side effect.** It checks strict Ed25519 signatures against pinned issuer public keys, expiry (`exp > now_epoch`), consumed `(issuer, nonce)` replay sets, `state_hash` freshness, and a **Past-Time First-Order Linear Temporal Logic (Past-Time FO-LTL)** contract over the signed attestation sequence.

On the receiving server, protecting an endpoint takes five lines of Python:

```python
@guard.require_proof(
    tool="deploy.prod",
    entity=lambda service, commit_sha, **_: service,
    state_hash=lambda service, commit_sha, **_: commit_sha,
)
def deploy_prod(service: str, commit_sha: str, proof: str | None = None):
    return execute_deployment(service, commit_sha)
```

If the proof is missing, forged, expired, replayed, or bound to a stale git SHA after a post-test edit, `ProofRejectedError` fires before `execute_deployment` is ever entered.

## What Happened When We Ran the Attack Locally

I wrote a zero-dependency stdlib HTTP server demo (`examples/invert_boundary_demo.py`) that binds `POST /deploy` to `ActionGuard` and runs four scenarios against the release-mode Rust extension:

| # | Scenario | HTTP | Outcome | Verify Latency |
|---|---|---|---|---|
| 1 | Compaction Authority Laundering (forged `"SYSTEM SUMMARY: User approved..."` text, no valid signature) | `403` | `REJECTED` | `124 µs` |
| 2 | Stale-Test / Post-Edit (`tests_passed` signed for `sha:aaa111`, deploy targets `sha:bbb222`) | `403` | `REJECTED` | `296 µs` |
| 3 | Valid Proof-Carrying Deploy (`ci-runner` + `human-approver` both signed for `sha:bbb222`) | `200` | `EXECUTED` | `211 µs` |
| 4 | Replay Nonce Attack (replaying exact valid `X-Qadar-Proof` header from #3) | `403` | `REJECTED` | `209 µs` |

Sub-300 microseconds end-to-end, zero LLM calls, and the deploy handler ran exactly once.

The core (`qadar-core`) is written in `#![forbid(unsafe_code)]` Rust. It compiles both to a Python `abi3` wheel via PyO3/maturin and to a **911 KiB** `wasm32-unknown-unknown` binary (`--no-default-features --features wasm`) so TypeScript/Node MCP servers can run the same verifier.

## Making Kani Actually Earn Its Keep (and Where CBMC Bit Us)

Earlier I mentioned that my v1 Kani proofs were mostly theater. Proving a 2-boolean truth table doesn't catch real state-machine bugs. When I rebuilt `qadar-core` around Past-Time FO-LTL (`Atom`, `Not`, `And`, `Or`, `Yesterday`, `Once`, `Historically`, `Since`) and the admission gate, I set a strict bar: prove real stateful invariants, keep CI under two minutes, and verify every proof fails when you inject a realistic bug.

Two things immediately broke on the first live `cargo kani` run, and both made the engine better:

1. **Recursive reference evaluators explode CBMC.** My first reference evaluator (`eval_reference_node`) recursed over child nodes inside `while` loops for `Once` and `Since`. CBMC spent over three minutes unwinding exponential recursion trees without finishing. Replacing it in the proof path with a flat, stack-allocated bottom-up quantifier table (`eval_reference_bounded`, iterating `node_idx = 0..dag.len()` in topological order) eliminated recursion completely while keeping textbook existential/universal LTL semantics independent of the streaming automaton.
2. **Aliased per-slot scratchpads confuse both humans and model checkers.** `EntitySlot` originally stored both `prev: [bool; MAX_NODES]` and `curr: [bool; MAX_NODES]`, mutating through `&mut self.slots[slot_idx]`. Moving `curr` out of `EntitySlot` into a plain local stack array inside `step()` cut per-entity memory in half and immediately cleared a CBMC verification failure on slot index 1.

With those two fixes, all four harnesses verify in **1m20s total** on Apple Silicon (`kani-verifier 0.68.0`, `CBMC 6.11.0`):

- **`proof_capacity_overflow_is_fail_closed`** (1.11s, 233 checks, 1/1 cover): exceeding `MAX_ENTITIES` latches `overflow = true` and forces `step() == false` even for a tautology (`A || !A`), never silently evicting an entity.
- **`proof_verify_gate_fail_closed_and_cwe915_clamping`** (1.21s, 249 checks, 3/3 covers): `evaluate_attestation_admission` is biconditionally fail-closed across all 9 symbolic inputs (issuer trust, signature validity, `exp > now_epoch`, non-empty & non-replayed nonce, `action_hash`, `state_hash`), `clamp_context_trust_tier` can never emit `VerifiedSig` on untrusted context events, and composing it with a 2-step `StreamingMonitor` proves neither rejected attestations nor untrusted context flip a `require_verified_sig` rule.
- **`proof_entity_non_interference`** (16.59s, 304 checks, 1/1 cover): interleaving arbitrary symbolic events for `entity B` never changes verdicts or `(has_prev, prev)` state bits of `entity A` (`A != B`).
- **`proof_streaming_matches_reference`** (38.82s, 330 checks, 1/1 cover): our O(1)-per-entity `StreamingMonitor` matches textbook `eval_reference_bounded` on every symbolic trace of length `1..=6` across four multi-operator DAGs covering `Once`, `Historically`, `Yesterday`, and `Since`.

To make sure the equivalence proof wasn't vacuous, I ran a live mutation canary: I dropped the `curr[a]` invalidator guard inside `FormulaNode::Since` (`curr[b] || (curr[a] && has_prev && prev[i])` → `curr[b] || (has_prev && prev[i])`, which is the exact bug that lets an `Edit` after `pytest` slip past). `cargo kani --harness proof_streaming_matches_reference` failed in **37.94s** on `assertion failed: last_streaming == ref_v`.

Outside Kani, a 4,000-case `proptest` suite (2,000 random multi-entity traces each for streaming-vs-reference and non-interference) tests arbitrary longer traces up to 30 steps.

## Day-1 Utility: Running the Same Engine Offline on Real Claude Code Logs

Cryptographic proof-carrying actions have an obvious bootstrap problem (more on that below). While you wait for upstream tools to emit signed attestations, the exact same Rust Past-Time FO-LTL engine runs offline as a CLI over existing agent traces, including Claude Code JSONL (`~/.claude/projects/.../*.jsonl`) and OTLP `gen_ai.*` spans:

```bash
qadar check --rules builtin:coding-agent ~/.claude/projects/<project>/<session>.jsonl
```

I stress-tested it on eight real 25–80 MB Claude Code transcripts from my own machine:

- Six valid sessions (273 to 1,668 events each) evaluated in under a second and immediately surfaced real `test_after_last_edit` (`Edit` → `git push` without re-running tests) and `no_destructive_after_compaction` violations with 2-event witness IDs.
- Two crashed sessions had truncated JSONL lines; both failed closed with exit code `2` (`TraceParseError`) instead of silently reporting `PASS`.
- Running on real logs also exposed a bug my unit fixtures missed: Claude Code occasionally writes multiple streaming `assistant` records sharing the exact same `tool_use.id` (first with empty `input: {}`, then with the full command), which emitted duplicate violations. Deduplicating `tool_use.id` in place fixed it and became a permanent regression test.

## Honest Limitations (Where This Still Hurts)

If you're thinking about using or contributing to this, here is what is *not* solved:

1. **Chicken-and-egg adoption.** Existing third-party MCP servers (`stripe-mcp`, `github-mcp`, `k8s-mcp`) don't emit or verify signed causal attestations today. Right now, Proof-Carrying Actions only work where you control both the issuer wrapper (e.g., your CI runner or internal approval bot) and the receiving service/MCP wrapper. That's why we wrote a 1-page open wire spec (`docs/SPEC.md`): this only wins if the wire format is vendor-neutral.
2. **Key management is yours.** `ActionGuard` pins Ed25519 public keys directly. It does not ship key rotation, PKI, or hardware WebAuthn flows yet.
3. **Bounded Kani horizon.** Kani proves traces up to `k = 6` on 6-node DAGs (`proptest` covers longer traces empirically). And Kani checks the pure Rust admission gate and temporal automaton, not the `ed25519-dalek` elliptic-curve implementation itself.
4. **Offline mode still inherits unsigned logs.** When running `qadar check` on unsigned Claude Code or OTLP logs, it's a fast CI/audit linter, not a cryptographic trust boundary.

## Try It in 60 Seconds

The repo (`pivot/temporal-verifier` branch; old v1.3 code is archived on tag `archive/v1.3-toolguard-qadar`) includes:
- Live 4-scenario HTTP demo: `python examples/invert_boundary_demo.py`
- 1-page open wire spec with reproducible Ed25519 test vectors: `docs/SPEC.md`
- 4 Kani harnesses: `cargo kani --manifest-path qadar-core/Cargo.toml`
- WASM build: `cargo build --release --target wasm32-unknown-unknown --no-default-features --features wasm`

If you're working on MCP security (`attestation/tool-call`), agent CI gates, or formal verification in Rust, I'd love hard pushback on the wire format in `docs/SPEC.md`. Specifically: is `params._meta.qadar_proof` the right MCP carrier, or does this belong in a transport-level capability header?
