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

1. **Upstream services (never the LLM) mint signed attestations.** When CI finishes running `pytest` on commit `sha:bbb222` (or you wrap it with `qadar attest-cmd -- pytest -q`), the runner signs a compact canonical JSON payload (`issuer: "ci-runner"`, `predicate: "tests_passed"`, `entity_key: "payments"`, `state_hash: "sha:bbb222"`, `exp`, `nonce`) with Ed25519. When a human approves a production deploy out-of-band, `qadar approve` prompts Touch ID / a hardware passkey (`alg: "webauthn-es256"`, `userVerification: "required"`) and signs `human_approved` bound to the SHA-256 digest of that exact canonical payload.
2. **The LLM is reduced to an untrusted courier.** It carries a `ProofBundle` in an HTTP header (`X-Qadar-Proof`, unpadded base64url JSON) or MCP metadata (`params._meta.qadar_proof`). It can get prompt-injected, hallucinate, or launder fake approvals through context compaction all day, and it still cannot forge an Ed25519 or P-256 hardware signature from `ci-runner` or `human-approver`.
3. **The receiving server verifies the proof before running the side effect.** It checks strict Ed25519 or WebAuthn P-256 signatures against pinned issuer public keys (including `<issuer>#<kid>` for key rotation), expiry (`exp > now_epoch`), durable SQLite `(issuer, nonce)` replay sets, `state_hash` freshness, and a **Past-Time First-Order Linear Temporal Logic (Past-Time FO-LTL)** contract over the signed attestation sequence, then optionally persists an Ed25519-signed bilateral `ExecutionReceipt`.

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

Sub-300 microseconds end-to-end over HTTP, zero LLM calls, and the deploy handler ran exactly once.

In Criterion microbenchmarks (`cargo bench -- --quick`), the Rust core verifies a single Ed25519 attestation plus temporal rule in **56.6 µs** (`549 µs` for 10 attestations, `2.78 ms` for 50). Evaluating temporal rules over raw traces runs in **4.6 µs** for 10 events, **8.2 µs** for 100 events, and **43.0 µs** for 1,000 events (**~43 ns/event**).

The core (`qadar-core`) is written in `#![forbid(unsafe_code)]` Rust. It compiles both to a unified Python `abi3` wheel via PyO3/maturin (`pip install qadar`) and to a **624 KiB** (`639,427` bytes) `qadar_core_bg.wasm` binary (`wasm-bindgen 0.2.130`). We ship a zero-npm-dependency `wasm-sdk/` around it, including a live stdio JSON-RPC 2.0 MCP receiver (`wasm-sdk/src/mcp_receiver.mjs`) verified for Node OpenSSL Ed25519 to Rust WASM `ed25519-dalek` interop and the `docs/SPEC.md` §6 conformance vectors.

## Hardening the Receiver for Real Production Runs

Getting a demo to pass is the easy part. Running a zero-trust receiving server means closing the operational holes where security tools usually break in production:

- **Hardware-backed human approval (WebAuthn / Touch ID / P-256 ES256).** Pure-Rust `p256` verification lives directly inside `#![forbid(unsafe_code)]` `qadar-core`, so the exact same code runs in Python and WASM. A zero-dependency local server (`WebAuthnApprovalServer`) and `qadar approve` mint `alg: "webauthn-es256"` attestations enforcing `userVerification: "required"` (`UP` and `UV` flags checked) and binding the WebAuthn challenge to `base64url(SHA-256(canonical_payload_bytes))`.
- **Crash-durable replay protection and bilateral receipts.** `SQLiteNonceStore` runs SQLite with `PRAGMA journal_mode=WAL`, `synchronous=FULL`, and atomic `BEGIN IMMEDIATE` + `INSERT ... ON CONFLICT(issuer, nonce) DO NOTHING` writes. Replay protection survives process restarts and 20-thread concurrency races. After verifying an action, the receiver can sign a bilateral `ExecutionReceipt` (`qadar_core.sign_receipt_json` / `verify_receipt`) and persist it in the same SQLite database for tamper-evident non-repudiation.
- **Zero-downtime `kid` key rotation and revocation.** When an attestation carries a non-empty `kid`, `verify_action` performs an exact `<issuer>#<kid>` lookup in `trusted_issuers` with zero silent fallback to the bare issuer key. Adding a new `kid` overlaps cleanly; deleting an old `kid` revokes it on the next request.
- **Real git/command attestation with TOCTOU checks.** `qadar keygen` writes `0600` private keys, and `qadar attest-cmd -- pytest -q` hashes git `HEAD` plus the full working tree before and after the command runs. If anything modifies a single byte while tests are executing (or afterward), `state_hash` fails closed.

## Making Kani Actually Earn Its Keep (and Being Honest About Proof Classes)

Earlier I mentioned that my v1 Kani proofs were mostly theater. Proving a 2-boolean truth table doesn't catch real state-machine bugs. When I rebuilt `qadar-core` around Past-Time FO-LTL (`Atom`, `Not`, `And`, `Or`, `Yesterday`, `Once`, `Historically`, `Since`) and the admission gate, I set a strict bar: prove real stateful invariants, run them live in GitHub Actions CI, and verify the proofs actually fail when you inject a realistic bug.

Two things immediately broke on the first live `cargo kani` run, and both made the engine better:

1. **Recursive reference evaluators explode CBMC.** My first reference evaluator (`eval_reference_node`) recursed over child nodes inside `while` loops for `Once` and `Since`. CBMC spent over three minutes unwinding exponential recursion trees without finishing. Replacing it in the proof path with a flat, stack-allocated bottom-up quantifier table (`eval_reference_bounded`, iterating `node_idx = 0..dag.len()` in topological order) eliminated recursion completely while keeping textbook existential/universal LTL semantics independent of the streaming automaton.
2. **Aliased per-slot scratchpads confuse both humans and model checkers.** `EntitySlot` originally stored both `prev: [bool; MAX_NODES]` and `curr: [bool; MAX_NODES]`, mutating through `&mut self.slots[slot_idx]`. Moving `curr` out of `EntitySlot` into a plain local stack array inside `step()` cut per-entity memory in half and immediately cleared a CBMC verification failure on slot index 1.

Bounded equivalence up to `k <= 6` still left an obvious question: does `StreamingMonitor::step` preserve every operator recurrence and clear trailing slots from *any* prior state without panicking or overflowing? To check that directly, I added a fifth harness, `proof_inductive_temporal_transition_laws_unbounded` (**Proof Class 1**), which starts from an arbitrary symbolic prior state `(has_prev, prev)` and proves one-step code-to-recurrence faithfulness for all 8 operators (`Atom`, `Not`, `And`, `Or`, `Yesterday`, `Once`, `Historically`, `Since`), zero stale trailing slot state, and panic/overflow freedom. Paired with Proof #1's **Proof Class 2** bounded equivalence against an independent textbook quantifier oracle (`k <= 6`), both checks complement each other cleanly (Proof #5 alone is code-to-recurrence faithfulness, not an independent unbounded quantifier theorem).

All **5 / 5 Kani harnesses** now run live in GitHub Actions CI (`1,619` CBMC checks, `10 / 10` `kani::cover!` reachability properties enforced by `scripts/kani_gate.py verify`, plus a KaPilot vacuity probe under `RUSTFLAGS="--cfg vacuity_probe"` gated by `scripts/kani_gate.py verify-vacuity`):

- **`proof_inductive_temporal_transition_laws_unbounded`** (11.92s, 503 checks, 4/4 covers): Proof Class 1 one-step code-to-recurrence faithfulness for all 8 operators, zero stale trailing slot state, and panic/overflow freedom from arbitrary symbolic prior state `(has_prev, prev)`, paired with Proof #1's bounded (`k <= 6`) independent quantifier oracle.
- **`proof_verify_gate_fail_closed_and_cwe915_clamping`** (2.72s, 249 checks, 3/3 covers): `evaluate_attestation_admission` is biconditionally fail-closed across all 9 symbolic inputs (issuer trust, signature validity, `exp > now_epoch`, non-empty and non-replayed nonce, `action_hash`, `state_hash`), `clamp_context_trust_tier` never emits `VerifiedSig` on untrusted context events, and composing it with `StreamingMonitor` proves neither rejected attestations nor untrusted context flip a `require_verified_sig` rule.
- **`proof_capacity_overflow_is_fail_closed`** (2.53s, 233 checks, 1/1 cover): exceeding `MAX_ENTITIES` latches `overflow = true` and forces `step() == false` even for a tautology (`A || !A`), never silently evicting an entity.
- **`proof_entity_non_interference`** (18.67s, 304 checks, 1/1 cover): interleaving arbitrary symbolic events for `entity B` never changes verdicts or `(has_prev, prev)` state bits of `entity A` (`A != B`).
- **`proof_streaming_matches_reference`** (44.86s, 330 checks, 1/1 cover): our O(1)-per-entity `StreamingMonitor` matches textbook `eval_reference_bounded` on every symbolic trace of length `1..=6` across four multi-operator DAGs covering `Once`, `Historically`, `Yesterday`, and `Since`.

To make sure the equivalence proof wasn't vacuous, I ran a live mutation canary: I dropped the `curr[a]` invalidator guard inside `FormulaNode::Since` (`curr[b] || (curr[a] && has_prev && prev[i])` to `curr[b] || (has_prev && prev[i])`, the exact bug that lets an `Edit` after `pytest` slip past). `cargo kani --harness proof_streaming_matches_reference` failed in **37.94s** on `assertion failed: last_streaming == ref_v`.

Outside Kani, the full test suite adds **600 adversarial `proptest` fuzz cases** across Ed25519, WebAuthn, `verify_action`, `evaluate_trace_rules`, `verify_receipt`, and single-bit-flip signatures (**0 panics, 100% fail-closed**), **4,000 temporal differential `proptest` cases**, **169 Python tests** (`83.29%` coverage across Python `3.10–3.13`), **40 Rust tests**, and **4 Node.js WASM/MCP E2E tests**.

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

1. **Chicken-and-egg adoption.** Existing third-party MCP servers (`stripe-mcp`, `github-mcp`, `k8s-mcp`) don't emit or verify signed causal attestations today. Right now, Proof-Carrying Actions only work where you control both the issuer wrapper (e.g., `qadar attest-cmd` in CI or `qadar approve` for Touch ID human sign-off) and the receiving service/MCP wrapper. That's why we wrote a short, open wire spec (`docs/SPEC.md`): this only wins if the wire format is vendor-neutral.
2. **Explicit key pinning vs. external PKI.** Receivers now support `<issuer>#<kid>` zero-downtime key rotation, instant revocation, and WebAuthn P-256 hardware passkeys, but public keys are still pinned explicitly in receiver configuration rather than fetched from a federated JWKS or OIDC trust store.
3. **Crypto primitive & proof-class boundary.** Kani formally verifies the pure Rust admission gate, CWE-915 clamp, entity non-interference, capacity overflow, bounded `k <= 6` equivalence against an independent textbook quantifier oracle (Proof Class 2), and one-step code-to-recurrence faithfulness + zero stale state from arbitrary prior state (Proof Class 1). It does not formally verify an unbounded quantifier theorem independently in Kani or the elliptic-curve arithmetic inside `ed25519-dalek` / `p256` (those are exercised by our adversarial `proptest` fuzz cases and conformance vectors).
4. **Offline mode still inherits unsigned logs.** When running `qadar check` on unsigned Claude Code or OTLP logs, it's a fast CI/audit linter, not a cryptographic trust boundary.

## Try It in 60 Seconds

The repo (old v1.3 code is archived on tag `archive/v1.3-toolguard-qadar`) includes:
- Live 4-scenario HTTP demo: `python examples/invert_boundary_demo.py`
- Git/command attester & Touch ID passkey approval CLI: `qadar keygen`, `qadar attest-cmd -- pytest -q`, `qadar approve`
- Zero-npm-dep Node.js WASM SDK & stdio MCP receiver (`624 KiB` `qadar_core_bg.wasm`): `wasm-sdk/`
- Open wire spec with Ed25519 vectors, `webauthn-es256`, `kid` rotation, and bilateral receipts: `docs/SPEC.md`
- 5 Kani harnesses (running live in CI): `cargo kani --manifest-path qadar-core/Cargo.toml`

If you're working on MCP security (`attestation/tool-call`), agent CI gates, or formal verification in Rust, I'd love hard pushback on the wire format in `docs/SPEC.md`. Specifically: is `params._meta.qadar_proof` the right MCP carrier, or does this belong in a transport-level capability header?
