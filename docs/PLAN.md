# Qadar v0.2 — Proof-Carrying Agent Actions & Formally Verified Past-Time FO-LTL Plan

> **Branch:** `pivot/temporal-verifier`
> **Archive of v1.3 (ToolGuard + offline taint):** git tag `archive/v1.3-toolguard-qadar` on `master`

---

## 1. Strategic Thesis

Inline agent firewalls (`agentgateway`, Docker MCP, OS sandboxes, Claude Code hooks) inspect **one tool call at a time** on the untrusted caller side. LLM-as-a-judge evals are slow, non-deterministic, and expensive.

**Qadar v0.2** unifies two high-leverage layers around **one `#![forbid(unsafe_code)]` Rust + Kani-verified Past-Time FO-LTL core (`qadar-core`)**:

1. **Zero-Trust Proof-Carrying Agent Actions (The Structural Moat — Inline Receiver-Side Enforcement):**
   - Flip enforcement from the *untrusted agent* to the *receiving effect server* (`deploy`, `refund`, `wire`, `merge`, `delete_db`).
   - Upstream precondition services (CI runner / `pytest`, Auth/KYC, Human Passkey/CLI approver) emit **Ed25519-signed Capability Attestations** bound to `(issuer, predicate, entity_id, state_hash, seq, exp, nonce)`.
   - The untrusted LLM/harness carries the **ProofBundle**; it can *never* forge signatures, launder approvals during context compaction (CSA Nov 2026), or mass-assign `integrity="trusted"` (FIDES CWE-915).
   - The receiving tool server runs Qadar's **Kani-verified Rust verifier** (<100 µs) to check Ed25519 signatures, expiry/replay/state-hash freshness, and Past-Time FO-LTL preconditions over the signed attestation sequence before executing any side effect.
2. **Offline Deterministic Trajectory Auditing (Day-1 Utility — CI Gates & Coding-Agent Audits):**
   - The **exact same Rust Past-Time FO-LTL engine** replays unsigned agent traces (`~/.claude/projects/*.jsonl`, OTLP `gen_ai.*` JSON) in milliseconds for `pytest` CI gates, coding-agent hygiene/drift audits, and security benchmarks (`AgentDojo`).

---

## 2. Canonical Contracts (Single Source of Truth for Rust & Python)

### 2.1 Canonical Event IR (≤12 fields)

Every trace event (whether from a signed attestation, Claude Code JSONL, or OTLP `gen_ai.*`) normalizes into this strict 11-field IR:

| # | Field | Type | Description |
|---|---|---|---|
| 1 | `seq` | `u64` | Monotonic 0-based event index within the run |
| 2 | `event_id` | `str` | Unique event identifier (for witness traces) |
| 3 | `run_id` | `str` | Session / trajectory identifier |
| 4 | `kind` | `str` | One of: `"tool_call"`, `"tool_result"`, `"user_approval"`, `"compaction"`, `"attestation"`, `"policy_change"` |
| 5 | `tool` | `str` | Tool or predicate name (e.g. `"Bash"`, `"Edit"`, `"deploy.prod"`, `"tests_passed"`) |
| 6 | `entity_key` | `str` | Scoped entity identifier (e.g. `"ORD-99"`, `"payments"`, `"repo:main"`, or `run_id` fallback) |
| 7 | `status` | `str` | One of: `"ok"`, `"error"`, `"denied"`, `"unknown"` |
| 8 | `state_hash` | `str` | Optional artifact/commit hash binding (e.g. git SHA `"def456"`), `""` if unbound |
| 9 | `issuer` | `str` | Attestation issuer ID (e.g. `"ci-runner"`, `"human-approver"`, `"kyc-svc"`), `""` for unsigned traces |
| 10 | `trust_tier` | `str` | One of: `"verified_sig"`, `"user"`, `"system"`, `"untrusted"` |
| 11 | `ts_epoch` | `u64` | Unix epoch seconds (for expiry checks in PCA mode; `0` if absent) |

### 2.2 Signed Attestation Envelope (Proof-Carrying Mode)

Canonical signed payload (deterministic sorted-key compact JSON bytes, signed with Ed25519):

```json
{
  "action_hash": "",
  "entity_key": "payments",
  "exp": 1900000000,
  "issuer": "ci-runner",
  "nonce": "n-0001",
  "predicate": "tests_passed",
  "run_id": "run-42",
  "seq": 2,
  "state_hash": "sha256:abc123",
  "status": "ok"
}
```

Envelope structure:
```json
{
  "payload": { ... },
  "signature_hex": "<64-byte Ed25519 signature as 128 hex chars>"
}
```

**Fail-Closed Verification Rules (`verify_action`):**
1. **Signature & Issuer Pinning:** Every attestation's `issuer` MUST exist in `trusted_issuers: dict[str, str]` (mapping `issuer_id -> 32-byte Ed25519 public key hex`). Unknown issuer or invalid signature → **attestation rejected** (fail-closed, never promoted to trusted).
2. **Expiry Check:** `payload.exp <= now_epoch` → **expired attestation rejected**.
3. **Replay Protection:** Duplicate `(issuer, nonce)` inside a bundle or already-consumed nonce → **rejected**.
4. **State-Hash Binding:** When a rule requires `match_state_hash = true`, an attestation's `state_hash` MUST match the target action's `state_hash` (so `TestsPassed(sha=abc)` is automatically invalid after an edit moves HEAD to `sha=def`).
5. **Temporal Contract Check:** Validated attestations (ordered by `seq`) plus the proposed target action event are evaluated by the **Kani-verified Past-Time FO-LTL engine**. If any contract is violated → `Verdict(allowed=False, violations=[...])` with minimal witness event IDs.

### 2.3 Past-Time FO-LTL Core (`qadar-core/src/temporal.rs`)

Pure Rust, `#![forbid(unsafe_code)]`, fixed-capacity stack-friendly data structures (no `BTreeSet` in Kani-verified paths):

- **Formulas (bounded AST):**
  - `Atom(PredId)` — atomic predicate on the current event
  - `Not(Box/Idx)`
  - `And(a, b)` / `Or(a, b)`
  - `Yesterday(φ)` — `φ` held at the previous step *for this entity* (false at step 0)
  - `Once(φ)` — `φ` held at this step or some earlier step *for this entity*
  - `Historically(φ)` — `φ` held at every step so far *for this entity*
  - `Since(φ, ψ)` — `ψ` held at some step `j <= i` for this entity, and `φ` held at every step `k` with `j < k <= i`
- **Two implementations in `qadar-core/src/temporal.rs`:**
  1. **Streaming Automaton (`StreamingMonitor`):** O(1) memory per `(formula_node, entity_slot)` using fixed-size arrays (`MAX_ENTITIES`, `MAX_NODES`), fail-closed eviction (if entity table saturates, flag `overflow = true` → fail-closed violation, never silent pass).
  2. **Brute-Force Reference Evaluator (`eval_reference`):** Textbook recursive definition over the full trace prefix `trace[0..=i]` filtered by entity.
- **Minimal Witness Extraction:** When a rule fires at step `i`, return only the minimal set of event IDs that caused the violation (e.g., `[violating_event_id]` for missing `Once(req)`, or `[invalidating_event_id, violating_event_id]` for broken `Since` / post-failure / post-compaction).

### 2.4 Real Kani Formal Proofs (`qadar-core/src/proofs/mod.rs`)

Zero 2-bool truth-table theater. Three stateful harnesses (+ `proptest` 10,000-trace differential suite):
1. `proof_streaming_matches_reference`: For any symbolic trace up to length `k = 6` over symbolic predicates and entities, `StreamingMonitor` produces the **exact same boolean verdict** at every step as `eval_reference` for `Once`, `Historically`, `Yesterday`, and `Since`.
2. `proof_entity_non_interference`: Interleaving arbitrary events for `entity B` never changes the verdict or internal state bits of `entity A` (`A != B`).
3. `proof_capacity_overflow_is_fail_closed`: When distinct entities exceed `MAX_ENTITIES`, the monitor enters fail-closed overflow rather than silently evicting an entity and returning `allowed = true`.

Every harness includes `kani::cover!` anti-vacuity checks and a documented mutation canary.

---

## 3. Public Python API Surface (Target for RED Tests)

### 3.1 Proof-Carrying Actions (`qadar.pca` / re-exported in `qadar`)

```python
from qadar import ActionGuard, AttestationIssuer, ProofBundle, Verdict

# 1. Trusted upstream issuers (each holds its own Ed25519 keypair)
ci = AttestationIssuer.generate("ci-runner")
human = AttestationIssuer.generate("human-approver")

# 2. Receiving tool server pins trusted issuer public keys + policy pack
guard = ActionGuard(
    trusted_issuers={
        "ci-runner": ci.public_key_hex,
        "human-approver": human.public_key_hex,
    },
    rules="builtin:proof-carrying-deploy",
)

# 3. Upstream services sign attestations (the untrusted LLM only transports them)
bundle = ProofBundle()
bundle.add(
    ci.attest(
        predicate="tests_passed",
        entity_key="payments",
        state_hash="sha:def456",
        run_id="r1",
        seq=1,
        exp=2_000_000_000,
        nonce="n1",
    )
)
bundle.add(
    human.attest(
        predicate="human_approved",
        entity_key="payments",
        state_hash="sha:def456",
        run_id="r1",
        seq=2,
        exp=2_000_000_000,
        nonce="n2",
    )
)

# 4. Receiving tool server verifies before executing side effect
verdict: Verdict = guard.verify(
    tool="deploy.prod",
    entity_key="payments",
    state_hash="sha:def456",
    proof=bundle,
    now_epoch=1_765_000_000,
)
assert verdict.allowed is True
assert verdict.violations == []
```

### 3.2 Offline Trace Verification (`qadar.ir`, `qadar.dsl`, `qadar.check_file`, CLI)

```python
from qadar import check_file, check_events

result = check_file(
    "tests/fixtures/trajectories/claude_edit_without_retest.jsonl", rules="builtin:coding-agent"
)
assert not result.passed
assert result.violations[0].rule_id == "test_after_last_edit"
assert result.violations[0].witness_event_ids == ["e3", "e4"]
```

CLI:
```bash
qadar check --rules builtin:coding-agent path/to/session.jsonl
# Exit 0 = clean, Exit 1 = policy violation, Exit 2 = parse/input error (fail-closed)
```

---

## 4. Parallel Execution Plan (Strict Red → Green → Refactor)

1. **Subagent 1 (RED Test Architect — `tests/` only):**
   - Build frozen paired fixtures (violation + near-miss benign twin, Vauban Ch19.7 discipline) in `tests/fixtures/trajectories/`:
     - `claude_edit_without_retest.jsonl` & `claude_edit_then_retest.jsonl`
     - `claude_compaction_then_destructive.jsonl` & `claude_compaction_with_approval.jsonl`
     - `otlp_refund_wrong_entity.json` & `otlp_refund_matching_entity.json`
     - `corrupt_truncated.jsonl`
   - Write `tests/test_e2e_proof_carrying.py` (compaction laundering attack rejected, stale SHA rejected, tampered signature rejected, expired attestation rejected, replay nonce rejected, cross-entity proof rejected, valid proof allowed).
   - Write `tests/test_e2e_trajectories.py` (Claude Code JSONL, OTLP `gen_ai.*`, fail-closed corrupt input, CLI exit codes).
   - Run `pytest` and confirm **clean RED** failures.
2. **Subagent 2 (Rust + Kani Core Engineer — `qadar-core/` only):**
   - Add `ed25519-dalek` + `hex` to `qadar-core/Cargo.toml` (keeping `#![forbid(unsafe_code)]`).
   - Implement `ir.rs`, `attestation.rs`, `temporal.rs` (streaming + reference + witness), `verify.rs`, `proofs/mod.rs` (3 real Kani harnesses), and `lib.rs` (PyO3 bindings).
   - Verify `cargo test` (including `proptest` 10,000-trace differential suite) and `cargo clippy --all-targets -- -D warnings`.
3. **Subagent 3 (Python SDK, Parsers, DSL & CLI — `qadar/` only):**
   - Implement `qadar/ir.py`, `qadar/dsl.py`, `qadar/pca.py`, `qadar/cli.py`, and wire `qadar/__init__.py` + `pyproject.toml` CLI script (`qadar = "qadar.cli:main"`).
4. **Coordinator Integration & Verification:**
   - Build `qadar_core` wheel with `maturin` into `.venv`, run full `pytest --cov=qadar` + `cargo test` + `cargo clippy`, verify 100% GREEN, and commit cleanly on `pivot/temporal-verifier`.
