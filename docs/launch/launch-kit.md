# Qadar v0.2 — Multi-Platform Launch Kit

> **Sequencing:** Do NOT blast all platforms on the same day.
> 1. **Day 1 (Tue/Wed, 8:30 AM ET):** Show HN (link directly to GitHub repo or blog post with repo at top) + immediately post the HN First Comment.
> 2. **Day 1 (10:00 AM ET):** X/Twitter thread (NO link in Tweet 1 — put the GitHub link in Reply 1!).
> 3. **Day 2–3 (staggered 24–48h):** `r/rust` (formal-verification + Kani CBMC angle), then 48h later `r/LocalLLaMA` (Claude Code transcript auditor + compaction-laundering angle).
> 4. **Day 3–5:** Post the PCAA v0.1 wire spec discussion to the **MCP Security Interest Group / OWASP Agentic AI** channels.

---

## 1. Show HN

### Title (76 chars — factual, em-dash, zero marketing adjectives)
```text
Show HN: Qadar – Proof-carrying agent actions with a Kani-verified Rust core
```

### First Comment (post immediately after submitting)
```text
Hi HN, I'm a systems engineer working on regulated AI infrastructure. Last week I deleted ~39k lines of my own MCP firewall and offline taint-tracking code after realizing I was fighting a losing game.

Caller-side proxies (`agentgateway`, Docker MCP, `nono`, `Pipelock`) are already well covered, and offline taint tracking on tool-call arguments hit a hard wall in TaintBench (F1 = 0.522 against LLM paraphrasing). Worse, late-2026 disclosures around context compaction authority laundering (CSA) and label mass-assignment forgery (FIDES CWE-915) showed that anything relying on the agent's context window or self-reported logs breaks when the harness gets confused.

So I flipped the enforcement boundary to the receiving tool server.

Instead of giving an agent an ambient OAuth token (`deploy:write`) and hoping a proxy catches bad calls, upstream services (CI runner, KYC, out-of-band human approver) mint Ed25519-signed attestations bound to `(entity_key, state_hash, exp, nonce)`. The untrusted LLM only carries the `ProofBundle` in `X-Qadar-Proof` (HTTP) or `params._meta.qadar_proof` (MCP). Before executing any side effect, the receiving endpoint verifies signatures, replay nonces, state-hash freshness, and a Past-Time FO-LTL temporal contract in Rust (`#![forbid(unsafe_code)]`).

A few technical details that might be interesting:

- **Live local demo (`python examples/invert_boundary_demo.py`):** zero-dep HTTP `/deploy` server guarded by a 5-line `@guard.require_proof(...)` decorator. Blocks compaction authority laundering, stale-SHA post-edit deploys, and replay nonces in 124–296 µs (release build).
- **4 Kani formal proofs (1m20s total, 1,116 CBMC checks, all `kani::cover!` anti-vacuity checks satisfied):** proves streaming-vs-textbook-reference equivalence for `Once`/`Historically`/`Yesterday`/`Since` (`k <= 6`), entity non-interference, fail-closed capacity overflow, and biconditional admission + CWE-915 clamping. Rewriting the reference evaluator from recursive to bottom-up iterative and moving `curr` out of `EntitySlot` into a local stack array fixed CBMC blowup and halved per-entity state. We also verified a `Since` mutation canary fails in ~38s.
- **Compiles to Python (`abi3` wheel via PyO3) and WASM (911 KiB `wasm32-unknown-unknown`)** from the same `#![forbid(unsafe_code)]` crate.
- **Offline mode for Day-1 utility:** the same Rust Past-Time FO-LTL engine runs via `qadar check` over real Claude Code JSONL (`~/.claude/projects/.../*.jsonl`) and OTLP `gen_ai.*` traces to catch skipped tests after edits or destructive commands after compaction.

What it doesn't do yet: third-party MCP servers don't emit signed attestations yet (so Proof-Carrying mode currently works where you control both issuer and receiver wrappers), key rotation/WebAuthn isn't built in, and Kani bounds traces to `k <= 6` (with 4,000 `proptest` cases covering longer traces).

The 1-page open wire spec with Ed25519 test vectors is in `docs/SPEC.md`. Would love sharp critique on the temporal contract model and whether `params._meta.qadar_proof` is the right MCP carrier.
```

---

## 2. X / Twitter Thread (NO link in Tweet 1 — put link in Reply 1)

**1/**
```text
I deleted 38,787 lines of my own AI agent firewall last week.

Trying to stop prompt injection by policing the LLM is like stopping bank fraud by shipping antivirus to the attacker's browser.

So I flipped the boundary to the receiving tool server. Here's how it works 🧵
```

**2/**
```text
Two 2026 findings broke caller-side agent security:
1. Offline taint tracking caps at F1=0.522 on TaintBench once an LLM paraphrases.
2. Context compaction launders fake "User approved" text into memory (CSA Nov '26).

Chat text and unsigned logs cannot carry authority.
```

**3/**
```text
The fix: Proof-Carrying Agent Actions.

- CI signs `tests_passed(service, git_sha)` with Ed25519
- Human signs `human_approved(service, git_sha)` out-of-band
- The LLM is just an untrusted courier carrying a `ProofBundle`
- The receiving server verifies before running `deploy`
```
*(Attach screenshot of the Mermaid architecture diagram or the 5-line `@guard.require_proof(...)` snippet rendered via ray.so)*

**4/**
```text
If the agent gets prompt-injected, compacts its context, edits a file after pytest passes, or replays an old token:

The receiving `/deploy` server rejects it in 124–296 µs (HTTP 403). Zero LLM calls.

Even if the agent bypasses every local proxy on your machine.
```
*(Attach terminal screenshot of `python examples/invert_boundary_demo.py` showing the 4-row latency table)*

**5/**
```text
Under the hood: `#![forbid(unsafe_code)]` Rust Past-Time FO-LTL (Python PyO3 + 911 KiB WASM).

4 Kani CBMC proofs verified in 1m20s (1,116 checks):
- Streaming == reference (Once/Since/Historically/Yesterday)
- Entity non-interference
- Fail-closed overflow & CWE-915 clamp
```

**6/**
```text
Because chicken-and-egg adoption is real, the same Rust engine runs offline today on Claude Code JSONL (`~/.claude/projects/.../*.jsonl`) and OTLP traces.

On my 30 MB logs it caught real post-edit `git push` without re-testing and post-compaction destructive calls in <1s.
```

**7/ (Closing — NO link here)**
```text
Open-sourced the whole thing (Apache 2.0) along with a 1-page vendor-neutral wire spec (`PCAA v0.1`) and reproducible Ed25519 test vectors.

Repo + spec + runnable demo in the reply below 👇
```

**Reply 1 (to Tweet 1 / Tweet 7 — put the link here):**
```text
GitHub repo + 1-page PCAA v0.1 wire spec + 4 Kani harnesses:
https://github.com/ptimizeroracle/toolguard/tree/pivot/temporal-verifier
```

---

## 3. Reddit Posts (Staggered 48h Apart — Distinct Angles, Never Cross-Post Identical Copy)

### Post A: `r/rust` (Day 2 — Formal Verification & Kani/CBMC Systems Angle)

**Title (77 chars):**
```text
Using Kani to formally verify a Past-Time FO-LTL engine (and where CBMC bit me)
```

**Body:**
```text
I just finished rebuilding the Rust core of an AI agent verification engine (`qadar-core`, `#![forbid(unsafe_code)]`, PyO3 + 911 KiB `wasm32` target) around a fixed-capacity Past-Time First-Order LTL streaming monitor and an Ed25519 attestation admission gate.

My earlier Kani harnesses were honestly pretty weak (basically checking a 4-state boolean function), so this time I wanted real stateful proofs that actually catch bugs and finish fast enough for CI.

Two things immediately broke on the first `cargo kani` run that might save other folks time:

1. **Branching recursion in the reference oracle exploded CBMC.** My textbook evaluator recursed on child AST nodes inside `while` loops for `Once`/`Since`, and CBMC chewed past 180s without terminating. Replacing it with a flat bottom-up stack table (`eval_reference_bounded`, iterating `node_idx = 0..dag.len()` in topological order) kept the exact textbook quantifier semantics (`∃ j`, `∀ k`) with zero recursion.
2. **Per-slot scratchpad aliasing.** Storing `curr: [bool; MAX_NODES]` inside each `EntitySlot` and mutating via `&mut self.slots[slot_idx]` tripped CBMC on slot 1. Moving `curr` into a local stack array inside `step()` halved per-entity memory and fixed it immediately.

Final numbers (`kani-verifier 0.68.0`, `CBMC 6.11.0`, Apple Silicon):
- `proof_capacity_overflow_is_fail_closed`: 1.11s (233 checks)
- `proof_verify_gate_fail_closed_and_cwe915_clamping`: 1.21s (249 checks, 3 covers)
- `proof_entity_non_interference`: 16.59s (304 checks)
- `proof_streaming_matches_reference` (`k <= 6`, `Once`/`Historically`/`Yesterday`/`Since`): 38.82s (330 checks)

To confirm the equivalence harness actually had teeth, I dropped the `curr[a]` invalidator guard inside `FormulaNode::Since` and Kani failed in 37.94s with a counterexample. Longer traces are covered by 4,000 `proptest` cases.

Repo (branch `pivot/temporal-verifier`, harnesses in `qadar-core/src/proofs/mod.rs`):
https://github.com/ptimizeroracle/toolguard/tree/pivot/temporal-verifier

Honest caveat: Kani still caps out around `k = 6` on 6-node DAGs before SAT time starts climbing fast. For folks verifying streaming state machines in Rust: at what point do you switch from Kani/CBMC to Lean 4 or Verus?
```

### Post B: `r/LocalLLaMA` (Day 4 — Coding-Agent Compaction Drift & Receiver-Side Proof Angle)

**Title (77 chars):**
```text
Auditing 30MB Claude Code logs in Rust + proof-carrying tool calls (demo)
```

**Body:**
```text
After seeing the CSA report on context compaction laundering fake approvals (and realizing caller-side MCP proxies are already crowded), I tore out ~39k lines of my old MCP firewall and built something narrower: a Rust Past-Time FO-LTL engine that works in two modes.

**1. Offline audit on your existing coding-agent logs (works today):**
Point it at `~/.claude/projects/.../*.jsonl` (or OTLP `gen_ai.*` JSON) to deterministically check multi-step rules without an LLM judge:
- `Edit` → `git push` without a passing test run after the *last* edit
- Context compaction boundary → destructive shell command without a fresh user approval

I ran it on 8 of my own 25–80 MB Claude Code sessions. It parsed 1,600+ events in <1s, caught real post-edit pushes and post-compaction destructive calls with exact 2-event witnesses, failed closed on 2 crashed/truncated sessions, and caught a sneaky bug where Claude Code emits duplicate streaming `tool_use.id` entries.

**2. Inline "Proof-Carrying Actions" (inverting the boundary):**
Instead of trusting the LLM or local proxies, upstream tools (`pytest` runner, human approver) sign Ed25519 attestations bound to `(entity, git_sha, exp, nonce)`. The receiving `/deploy` or `/refund` endpoint verifies the bundle in **124–296 µs** via a 5-line decorator:

```python
@guard.require_proof(
    tool="deploy.prod",
    entity=lambda service, commit_sha, **_: service,
    state_hash=lambda service, commit_sha, **_: commit_sha,
)
def deploy_prod(service: str, commit_sha: str, proof: str | None = None):
    return execute_deployment(service, commit_sha)
```

Even if the agent gets prompt-injected or launders an approval during compaction, it can't forge `ci-runner`'s signature for the new git SHA.

Limitation: third-party MCP servers don't emit signed attestations yet, so Proof-Carrying mode currently only works on internal tools you wrap yourself.

Repo + runnable 4-scenario HTTP demo (`python examples/invert_boundary_demo.py`) + 1-page wire spec (`docs/SPEC.md`):
https://github.com/ptimizeroracle/toolguard/tree/pivot/temporal-verifier

Curious what multi-step failure modes people are seeing most often in long autonomous coding runs: skipped retests after edits, compaction drift, or retry loops?
```

---

## 4. MCP Security Interest Group / OWASP Agentic AI Spec Pitch

**Subject / Discussion Title:**
```text
[Proposal] PCAA v0.1: Extending MCP tool-call attestation to temporal causal preconditions (`_meta.qadar_proof`)
```

**Body:**
```text
Current MCP `attestation/tool-call` drafts bind a single invocation's identity, tool arguments, and intent justification. That solves single-call attribution, but leaves multi-step causal preconditions unenforced at the receiving server. For example:

- Ensuring `deploy(service, sha)` only executes if `tests_passed(service, sha)` and `human_approved(service, sha)` were signed by independent issuers for the *current* commit hash (preventing stale-test TOCTOU after an edit).
- Ensuring `refund(order_id)` only executes if `kyc_verified(order_id)` was signed for that exact entity (preventing cross-entity confusion).
- Preventing context-compaction authority laundering (CSA Nov 2026) and JSON trust-label mass assignment (FIDES CWE-915) by refusing to derive authority from LLM context or unsigned traces.

We put together a minimal, vendor-neutral 1-page wire spec (**PCAA v0.1**) and a `#![forbid(unsafe_code)]` Rust reference verifier (compiles to Python/PyO3 and a 911 KiB `wasm32` module, with 4 Kani CBMC proofs verified in ~80s):

- **Canonical 10-field `AttestationPayload`** signed with strict Ed25519 over sorted compact UTF-8 JSON.
- **MCP transport binding:** `params._meta.qadar_proof` (plus HTTP `X-Qadar-Proof` unpadded base64url header).
- **7 mandatory fail-closed admission codes:** `unknown_issuer`, `empty_nonce`, `invalid_signature`, `expired`, `replay_nonce`, `action_hash_mismatch`, `state_hash_mismatch` + CWE-915 clamping.
- **Past-Time FO-LTL temporal rules** (`Once`, `Since`, `Historically`, `Yesterday`) evaluated per `entity_key` in <300 µs.
- **Reproducible Ed25519 conformance vectors** included in `docs/SPEC.md`.

Spec: `docs/SPEC.md`
Reference verifier & Kani proofs: `qadar-core/`

Open questions for the SIG:
1. Should causal proof bundles ride inside `params._meta` (preserving JSON-RPC compatibility across stdio and Streamable HTTP) or as a dedicated MCP transport header?
2. Should issuer key discovery follow standard JWKS / DID documents or explicit receiver-side pinning first?
```
