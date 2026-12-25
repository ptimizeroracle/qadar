# Qadar v0.2 — Multi-Platform Launch Kit

> **Sequencing (80/20 flywheel — skip Product Hunt / Discord bloat):**
> 1. **Pre-launch gate:** Verify `pip install qadar` works live from PyPI and `ptimizeroracle/qadar` is Public.
> 2. **Day 1 (Tue/Wed, 8:30–9:00 AM ET):** Show HN (link directly to GitHub repo) + immediately post the HN First Comment. Stay online 2–4h to answer every comment within 30 minutes.
> 3. **Day 1 (9:30–10:00 AM ET):** Syndicate `blog-post.md` to `dev.to` (mention the live HN thread at top) + post X/Twitter thread (NO link in Tweet 1 — put the GitHub link in Reply 1!).
> 4. **Day 2–4 (staggered 48h apart, distinct angles):** `r/rust` (formal-verification + Kani CBMC angle), then 48h later `r/LocalLLaMA` (Claude Code transcript auditor + compaction-laundering angle).
> 5. **Day 4–5:** Post the PCAA v0.1 wire spec discussion to the **MCP Security Interest Group / OWASP Agentic AI** channels.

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

Instead of giving an agent an ambient OAuth token (`deploy:write`) and hoping a proxy catches bad calls, upstream services (CI runner via `qadar attest-cmd`, KYC, or a human via Touch ID / Passkey `qadar approve`) mint Ed25519 or WebAuthn P-256 (ES256) attestations bound to `(entity_key, state_hash, exp, nonce)`. The untrusted LLM only carries the `ProofBundle` in `X-Qadar-Proof` (HTTP) or `params._meta.qadar_proof` (MCP). Before executing any side effect, the receiving endpoint verifies signatures, `<issuer>#<kid>` pinned keys, durable SQLite replay nonces, state-hash freshness, and a Past-Time FO-LTL temporal contract in `#![forbid(unsafe_code)]` Rust, and can persist a signed bilateral `ExecutionReceipt`.

A few technical details that might be interesting:

- **Live local demo (`python examples/invert_boundary_demo.py`) + Criterion benchmarks:** zero-dep HTTP `/deploy` server guarded by a 5-line `@guard.require_proof(...)` decorator blocks compaction authority laundering, stale-SHA post-edit deploys, and replay nonces in 124–296 µs end-to-end. In Criterion (`cargo bench -- --quick`), `verify_action/1` takes 56.6 µs (`549 µs` for 10, `2.78 ms` for 50) and `evaluate_trace_rules/1000` takes 43.0 µs (~43 ns/event).
- **5/5 Kani formal proofs running live in GitHub Actions CI (1,619 CBMC checks, 10/10 `kani::cover!` properties + KaPilot vacuity probe gated by `scripts/kani_gate.py`):** includes `proof_inductive_temporal_transition_laws_unbounded` (11.92s, 503 checks, 4/4 covers) proving Proof Class 1 one-step code-to-recurrence faithfulness for all 8 operators + zero stale trailing slot state + panic/overflow freedom from arbitrary symbolic prior state `(has_prev, prev)`, paired with Proof #1's Proof Class 2 bounded `k <= 6` equivalence against an independent textbook quantifier oracle (`44.86s`, with a `Since` mutation canary failing in `37.94s`), entity non-interference (`18.67s`), fail-closed capacity overflow (`2.53s`), and biconditional admission + CWE-915 clamping (`2.72s`).
- **Production receiver hardening & hardware approval:** pure-Rust `p256` WebAuthn ES256 verification (`userVerification: "required"`, SHA-256 canonical challenge binding) with zero-dep `WebAuthnApprovalServer` + `qadar approve`; crash-durable `SQLiteNonceStore` (WAL, `synchronous=FULL`, atomic `BEGIN IMMEDIATE` + `INSERT ... ON CONFLICT(issuer, nonce) DO NOTHING` surviving restarts and 20-thread concurrency races); exact `<issuer>#<kid>` key rotation/revocation; signed bilateral `ExecutionReceipt`s; and `qadar keygen` (`0600`) + `qadar attest-cmd -- pytest -q` (hashing git `HEAD` + working tree with TOCTOU checks).
- **Python PyO3 + 624 KiB WASM Node.js MCP receiver:** same `#![forbid(unsafe_code)]` crate builds a single unified Python `abi3` wheel (`pip install qadar`, Python `3.10–3.13`) and a 624 KiB `qadar_core_bg.wasm` (`wasm-bindgen 0.2.130`). `wasm-sdk/` has zero npm deps and ships a live stdio JSON-RPC 2.0 MCP receiver (`wasm-sdk/src/mcp_receiver.mjs`) verified for Node OpenSSL Ed25519 ↔ Rust WASM interop.
- **Test & fuzz coverage:** 600 adversarial `proptest` fuzz cases across Ed25519, WebAuthn, `verify_action`, `evaluate_trace_rules`, `verify_receipt`, and bit-flipped signatures (0 panics, 100% fail-closed), 4,000 temporal differential `proptest` cases, 169 Python tests (83.29% coverage across Python 3.10–3.13), 40 Rust tests, and 4 Node.js WASM/MCP E2E tests (9/9 CI jobs + CodeQL green).
- **Offline mode for Day-1 utility:** `qadar check` runs the same Rust engine over Claude Code JSONL (`~/.claude/projects/.../*.jsonl`) and OTLP `gen_ai.*` traces to catch skipped tests after edits or destructive commands after compaction.

What it doesn't do yet: third-party MCP servers don't emit signed attestations yet (so Proof-Carrying mode currently works where you control both issuer and receiver wrappers), receiver public keys are explicitly pinned rather than federated via JWKS/OIDC, and Kani verifies the temporal/admission kernel rather than the `ed25519-dalek`/`p256` curve math.

The open wire spec (with Ed25519 test vectors, `webauthn-es256`, `kid` rotation, and bilateral receipts) is in `docs/SPEC.md`. Would love sharp critique on the temporal contract model and whether `params._meta.qadar_proof` is the right MCP carrier.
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

- `qadar attest-cmd` signs `tests_passed(service, sha)` with Ed25519 + TOCTOU check
- `qadar approve` signs `human_approved` via Touch ID / WebAuthn P-256
- The LLM only carries a `ProofBundle`; the receiver verifies it
```
*(Attach screenshot of the Mermaid architecture diagram or the 5-line `@guard.require_proof(...)` snippet rendered via ray.so)*

**4/**
```text
If the agent gets prompt-injected, compacts context, edits 1 byte after pytest, or replays a token:

The receiver rejects it in 56.6 µs core (124–296 µs HTTP 403). Zero LLM calls.

Durable SQLite WAL replay store, `kid` key rotation & signed receipts built in.
```
*(Attach terminal screenshot of `python examples/invert_boundary_demo.py` showing the 4-row latency table)*

**5/**
```text
Under the hood: `#![forbid(unsafe_code)]` Rust Past-Time FO-LTL (PyO3 + 624 KiB WASM MCP receiver, ~43 ns/event).

5/5 Kani proofs live in CI (1,619 checks, 10/10 covers + KaPilot vacuity):
- Class 1 recurrence faithfulness + zero stale state
- Class 2 k<=6 oracle, non-interference, overflow & CWE-915 clamp
600 fuzz cases: 0 panics.
```

**6/**
```text
Because chicken-and-egg adoption is real, the same Rust engine runs offline today on Claude Code JSONL (`~/.claude/projects/.../*.jsonl`) and OTLP traces.

On my 30 MB logs it caught real post-edit `git push` without re-testing and post-compaction destructive calls in <1s.
```

**7/ (Closing — NO link here)**
```text
Open-sourced the whole thing (Apache 2.0): `pip install qadar` (`abi3` wheel) + zero-dep Node WASM SDK, `qadar attest-cmd` & Touch ID `qadar approve`, PCAA v0.1 wire spec, and 5 Kani proofs (9/9 CI green).

Repo + spec + runnable demo in the reply below 👇
```

**Reply 1 (to Tweet 1 / Tweet 7 — put the link here):**
```text
GitHub repo + PCAA v0.1 wire spec + 5 Kani harnesses + Node WASM MCP receiver:
https://github.com/ptimizeroracle/qadar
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
I just finished rebuilding the Rust core of an AI agent verification engine (`qadar-core`, `#![forbid(unsafe_code)]`, PyO3 + 624 KiB `qadar_core_bg.wasm` via `wasm-bindgen 0.2.130`) around a fixed-capacity Past-Time First-Order LTL streaming monitor, pure-Rust Ed25519 + WebAuthn P-256 (`p256`) attestation admission, and signed bilateral receipts.

My earlier Kani harnesses were honestly pretty weak (basically checking a 4-state boolean function), so this time I wanted real stateful proofs that actually catch bugs and run live in GitHub Actions CI.

Two things immediately broke on the first `cargo kani` run that might save other folks time:

1. **Branching recursion in the reference oracle exploded CBMC.** My textbook evaluator recursed on child AST nodes inside `while` loops for `Once`/`Since`, and CBMC chewed past 180s without terminating. Replacing it with a flat bottom-up stack table (`eval_reference_bounded`, iterating `node_idx = 0..dag.len()` in topological order) kept the exact textbook quantifier semantics (`∃ j`, `∀ k`) with zero recursion.
2. **Per-slot scratchpad aliasing.** Storing `curr: [bool; MAX_NODES]` inside each `EntitySlot` and mutating via `&mut self.slots[slot_idx]` tripped CBMC on slot 1. Moving `curr` into a local stack array inside `step()` halved per-entity memory and fixed it immediately.

Bounded equivalence up to `k <= 6` still left an obvious question about arbitrary prior states and trailing slot cleanup, so I added a fifth harness (`proof_inductive_temporal_transition_laws_unbounded`, Proof Class 1) that starts from arbitrary symbolic prior state `(has_prev, prev)` and proves one-step code-to-recurrence faithfulness for all 8 operators (`Atom`, `Not`, `And`, `Or`, `Yesterday`, `Once`, `Historically`, `Since`), zero stale trailing slot state, and panic/overflow freedom — paired with Proof #1's Proof Class 2 bounded (`k <= 6`) equivalence against the independent textbook quantifier oracle.

Final numbers running live in GitHub Actions CI (5/5 Kani harnesses verified, 1,619 CBMC checks, 10/10 `kani::cover!` properties + KaPilot vacuity probe gated by `scripts/kani_gate.py`):
- `proof_inductive_temporal_transition_laws_unbounded`: 11.92s (503 checks, 4/4 covers)
- `proof_capacity_overflow_is_fail_closed`: 2.53s (233 checks, 1/1 cover)
- `proof_verify_gate_fail_closed_and_cwe915_clamping`: 2.72s (249 checks, 3/3 covers)
- `proof_entity_non_interference`: 18.67s (304 checks, 1/1 cover)
- `proof_streaming_matches_reference` (`k <= 6`, `Once`/`Historically`/`Yesterday`/`Since`): 44.86s (330 checks, 1/1 cover)

To confirm the equivalence harness actually had teeth, I dropped the `curr[a]` invalidator guard inside `FormulaNode::Since` and Kani failed in 37.94s with a counterexample. Criterion benchmarks (`cargo bench -- --quick`): `verify_action/1` in 56.6 µs (`549 µs` for 10, `2.78 ms` for 50) and `evaluate_trace_rules/1000` in 43.0 µs (~43 ns/event). Outside Kani we run 600 adversarial `proptest` fuzz cases across Ed25519, WebAuthn, `verify_action`, `evaluate_trace_rules`, `verify_receipt`, and bit-flipped signatures (0 panics, 100% fail-closed) plus 4,000 differential temporal `proptest` cases.

Repo (harnesses in `qadar-core/src/proofs/mod.rs`):
https://github.com/ptimizeroracle/qadar

Honest caveat: bounded equivalence against the independent textbook quantifier oracle caps around `k = 6` on 6-node DAGs before SAT time climbs, which is why we paired it with Proof #5's Proof Class 1 one-step code-to-recurrence faithfulness + zero stale state harness over arbitrary `(has_prev, prev)` (rather than claiming Proof #5 alone is an independent unbounded quantifier theorem). For folks verifying streaming state machines in Rust: do you stick with bounded Kani + Class 1 recurrence harnesses, or switch to Verus or Lean 4?
```

### Post B: `r/LocalLLaMA` (Day 4 — Coding-Agent Compaction Drift & Receiver-Side Proof Angle)

**Title (77 chars):**
```text
Auditing 30MB Claude Code logs in Rust + proof-carrying tool calls (demo)
```

**Body:**
```text
After seeing the CSA report on context compaction laundering fake approvals (and realizing caller-side MCP proxies are already crowded), I tore out ~39k lines of my old MCP firewall and built something narrower: a `#![forbid(unsafe_code)]` Rust Past-Time FO-LTL engine that works in two modes.

**1. Offline audit on your existing coding-agent logs (works today):**
Point it at `~/.claude/projects/.../*.jsonl` (or OTLP `gen_ai.*` JSON) to deterministically check multi-step rules without an LLM judge (~43 ns/event at 1,000 events in Criterion):
- `Edit` → `git push` without a passing test run after the *last* edit
- Context compaction boundary → destructive shell command without a fresh user approval

I ran it on 8 of my own 25–80 MB Claude Code sessions. It parsed 1,600+ events in <1s, caught real post-edit pushes and post-compaction destructive calls with exact 2-event witnesses, failed closed on 2 crashed/truncated sessions, and caught a sneaky bug where Claude Code emits duplicate streaming `tool_use.id` entries.

**2. Inline "Proof-Carrying Actions" (inverting the boundary):**
Instead of trusting the LLM or local proxies, `qadar attest-cmd -- pytest -q` hashes git `HEAD` + the working tree (with a TOCTOU check where editing 1 byte invalidates `state_hash`) and signs `tests_passed` with Ed25519, while `qadar approve` launches a zero-dep local Touch ID / Passkey server (`alg: "webauthn-es256"`, `userVerification: "required"`) for hardware human approval. The receiving `/deploy` or `/refund` endpoint verifies the bundle in **56.6 µs** core (**124–296 µs** end-to-end HTTP) via a 5-line decorator, backed by a crash-durable `SQLiteNonceStore` (WAL + `BEGIN IMMEDIATE`), `<issuer>#<kid>` key rotation, and signed bilateral execution receipts:

```python
@guard.require_proof(
    tool="deploy.prod",
    entity=lambda service, commit_sha, **_: service,
    state_hash=lambda service, commit_sha, **_: commit_sha,
)
def deploy_prod(service: str, commit_sha: str, proof: str | None = None):
    return execute_deployment(service, commit_sha)
```

There's also a zero-npm-dep Node.js WASM SDK (`wasm-sdk/`, 624 KiB `qadar_core_bg.wasm`) with a live stdio JSON-RPC 2.0 MCP receiver (`wasm-sdk/src/mcp_receiver.mjs`) if your tool servers are in JS/TS.

Even if the agent gets prompt-injected or launders an approval during compaction, it can't forge `ci-runner`'s Ed25519 signature or your Touch ID passkey for the new git SHA.

Limitation: third-party MCP servers don't emit signed attestations yet, so Proof-Carrying mode currently works on internal tools you wrap yourself.

Repo + runnable 4-scenario HTTP demo (`python examples/invert_boundary_demo.py`) + wire spec (`docs/SPEC.md`):
https://github.com/ptimizeroracle/qadar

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

- Ensuring `deploy(service, sha)` only executes if `tests_passed(service, sha)` and `human_approved(service, sha)` were signed by independent issuers (Ed25519 CI runner + WebAuthn P-256 hardware passkey) for the *current* commit hash (preventing stale-test TOCTOU after an edit).
- Ensuring `refund(order_id)` only executes if `kyc_verified(order_id)` was signed for that exact entity (preventing cross-entity confusion).
- Preventing context-compaction authority laundering (CSA Nov 2026) and JSON trust-label mass assignment (FIDES CWE-915) by refusing to derive authority from LLM context or unsigned traces.

We put together a minimal, vendor-neutral wire spec (**PCAA v0.1**) and a `#![forbid(unsafe_code)]` Rust reference verifier (Python PyO3 + 624 KiB `qadar_core_bg.wasm` with a zero-npm-dep Node.js stdio JSON-RPC 2.0 MCP receiver in `wasm-sdk/src/mcp_receiver.mjs`, verified by 5/5 Kani CBMC proofs live in CI with 1,619 checks, 10/10 covers, and a KaPilot vacuity gate — pairing Proof Class 1 code-to-recurrence faithfulness + zero stale state with Proof Class 2 bounded `k <= 6` independent quantifier equivalence):

- **Canonical 10-field `AttestationPayload`** signed with strict Ed25519 or hardware WebAuthn P-256 (`alg: "webauthn-es256"`, `UP`/`UV` required, SHA-256 canonical challenge binding) over sorted compact UTF-8 JSON.
- **Zero-downtime `kid` key rotation & bilateral receipts:** exact `<issuer>#<kid>` lookup (zero silent fallback) and Ed25519-signed `ExecutionReceiptPayload` for receiver non-repudiation.
- **MCP transport binding:** `params._meta.qadar_proof` (plus HTTP `X-Qadar-Proof` unpadded base64url header).
- **7 mandatory fail-closed admission codes:** `unknown_issuer`, `empty_nonce`, `invalid_signature`, `expired`, `replay_nonce`, `action_hash_mismatch`, `state_hash_mismatch` + CWE-915 clamping.
- **Past-Time FO-LTL temporal rules** (`Once`, `Since`, `Historically`, `Yesterday`) evaluated per `entity_key` in 56.6 µs core (`verify_action/1`, ~43 ns/event for trace evaluation).
- **Reproducible Ed25519 conformance vectors** included in `docs/SPEC.md` (and verified end-to-end across Python PyO3 and Node OpenSSL ↔ Rust WASM).

Spec: `docs/SPEC.md`
Reference verifier & 5 Kani proofs: `qadar-core/`
Zero-dep Node.js WASM MCP receiver: `wasm-sdk/`

Open questions for the SIG:
1. Should causal proof bundles ride inside `params._meta` (preserving JSON-RPC compatibility across stdio and Streamable HTTP) or as a dedicated MCP transport header?
2. Should issuer key discovery extend `<issuer>#<kid>` explicit receiver pinning with standard JWKS / DID documents?
```
