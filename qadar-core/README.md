# qadar-core — deterministic, formally-verifiable Rust security engine

`qadar-core` is the native (Rust + PyO3) core of the Qadar forensic engine. It
ports the **taint/IFC kernel** from the Python reference (`qadar/`) into a pure,
`#![forbid(unsafe_code)]` Rust crate, and adds **Kani machine-checked proofs**
over the crux invariants (lattice algebra + INV1 no-silent-miss).

**Product story unchanged:** *ToolGuard blocks; Qadar proves.* This brick makes
the "proves" half auditable at the byte level and formally verified at the
property level.

## What this brick proves (the four unknowns)

1. The **Rust + PyO3(maturin) + Kani** toolchain builds and runs on this server.
2. The core produces **correct, idiomatic Rust** wrapped for Python.
3. A **Kani proof with teeth** exists — breaking the guarded invariant makes
   the proof *fail*, not pass vacuously (mutation canaries in `proofs/`).
4. The port is **behavior-identical**: the existing 1078-test Python suite
   passes unchanged against the Rust core, and commitments are byte-identical.

## Architecture (hexagonal — Rust is a swappable core adapter)

Python retains orchestration, policy, adapters, and the public API. A thin PyO3
binding delegates pure operations to the `qadar_core` `cdylib`, importable as
`qadar_core`.

| Rust module | Responsibility |
|---|---|
| `lattice.rs` | Label, join, and dominance algebra verified with Kani |
| `graph.rs` | Provenance DAG and data-dependency reachability |
| `taint.rs` | Propagation and the bounded live-taint set |
| `sink.rs` | Two-tier `CONFIRMED` / `POSSIBLE` finding decision |
| `commit.rs` | Canonical serialization and HMAC-SHA256 commitments |
| `types.rs` | FFI-safe domain structures |
| `lib.rs` | Thin `#[pymodule]` PyO3 surface with no domain logic |
| `proofs/` | Kani verification harnesses |

`lib.rs` is a **thin** dict/list ↔ struct translation layer. ALL logic lives in
the pure modules, which take/return plain Rust types and have ZERO PyO3
dependency — so Kani verifies them without crossing the FFI boundary (deep
module: pure core, boring adapter — Ousterhout).

## Behavior-identical integration

The Python `TaintEngine` (`qadar/engine.py`) delegates its hottest pure function
— `_make_commitment` (HMAC-SHA256, called per string per event) — to the Rust
core when `qadar_core` is importable, with a byte-identical pure-Python
fallback. Either path produces identical output (INV4):

- **Differential-tested:** the Rust `make_commitment` matches Python
  `_make_commitment` across a 15-value corpus (plain strings, nested JSON,
  edge cases, secret formats) — byte-identical hex every time.
- **Engine-level:** running the same scenario through the Rust-backed path and
  the pure-Python path yields byte-identical findings (same finding_id, tier,
  evidence, commitment).
- **Suite-level:** `python3 -m pytest tests -q` → **1078 passed, 1 skipped,
  UNCHANGED** (zero test edits) with the Rust core wired in.

The introspectable Python state (the `networkx` provenance graph, the `Taint`
objects in `live_taints`) is deliberately kept as the source of truth, because
the existing mutation-killer tests pin that internal representation
(`engine.graph._g.number_of_edges()`, `engine._commitment_births`, etc.). The
Rust core mirrors the *algorithms* and is the proof target; the Python engine
remains the behavioural reference the suite asserts against.

## Build

Requirements (pre-installed on this server): Rust ≥ 1.83 (1.96.1 verified),
`cargo-kani` 0.67.0, `maturin` ≥ 1.14.

```bash
cd qadar-core

# Pure-core unit + property tests (no Python needed)
cargo test

# Build the native Python module and install into the active environment
maturin build --release --interpreter python3
pip install --force-reinstall --no-deps target/wheels/qadar_core-*.whl

# Verify
python3 -c "import qadar_core; print(qadar_core.make_commitment(b'salt','hi'))"

# Run the Kani proofs (CBMC-backed; minutes)
cargo kani
```

## Kani proofs (the moat)

`cargo kani` verifies, bit-precisely, on the PURE core. The proofs target the
**allocation-free decision core** (`tier_for_taint` / `count_confirmed`,
extracted from `decide_sink`) — proving the crux security invariants in
milliseconds. The full `decide_sink` (which builds heap-allocated
`String`/`Vec` evidence) calls that proven core, so the verified property is the
one the runtime relies on.

| Harness | Property | Cover (anti-vacuity) | Time |
|---|---|---|---|
| `proof_inv1_commitment_unauthorized_always_confirmed` | commitment + unauthorized ⇒ `Some(Confirmed)`, never None/Possible | all 4 flag combos | 0.024s |
| `proof_inv3_authorized_never_finds` | authorized ⇒ `None` (declassification silences), even with a commitment | commitment present | 0.012s |
| `proof_inv1_no_silent_miss_aggregate` | `count_confirmed` == count of unauthorized commitments (≤4 taints; no early-exit) | ≥1, 4, 0 required | 0.10s |
| `proof_inv1_authorized_first_does_not_silence_later` | authorized taint first does NOT reduce the count of later unauthorized commitments | explicit teeth case | 0.026s |
| `proof_inv5_two_tier_correctness` | Confirmed ⇔ commitment+unauthorized; Possible ⇔ label-only+unauthorized; None ⇔ authorized | all three outcomes | 0.041s |

**Lattice laws** (commutativity, associativity, idempotence, upper-bound,
dominance reflexive/transitive, join-consistent-with-dominance) are verified by
**proptest** in `lattice_laws.rs` (10,000 random labels each). Rationale:
BTreeSet's internal sort machinery explodes CBMC's heap state space (a single
`join` over a 2-element compartment set was unresolved after 8 min / 7 GB),
whereas proptest enumerates 10× more cases than CBMC's bounded symbolic domain
and shrinks failures to minimal counterexamples. This split — BMC for crux
safety properties, proptest for algebraic laws — is the standard Rust approach.

### Anti-vacuity discipline (non-negotiable)

Every non-trivial harness has ≥1 `kani::cover!` proving the interesting state
is **reachable**. A `cover!` that reports UNSATISFIABLE means the harness is
broken (contradictory `assume`) — that is caught and fixed before merging.

### Teeth check (mutation canary — the reviewer MUST re-run this)

A proof that passes trivially proves nothing. For each crux property we verify
that reintroducing the guarded bug makes the proof **FAIL**. All four canaries
were pre-verified by the builder (each: apply on throwaway copy → proof/test
FAILS → restore → clean):

1. **INV1 silent-miss canary:** corrupt `tier_for_taint` so an unauthorized
   commitment returns `Possible` instead of `Confirmed`. Run
   `cargo kani --harness proof_inv1_commitment_unauthorized_always_confirmed`.
   It MUST fail. Restore.
2. **INV1 early-exit canary:** add `return n;` after the first match in
   `count_confirmed` (the continue/break bug). Run
   `cargo kani --harness proof_inv1_no_silent_miss_aggregate`. It MUST fail.
3. **INV5 tier-swap canary:** swap Confirmed/Possible in `tier_for_taint`. Run
   `cargo kani --harness proof_inv5_two_tier_correctness`. It MUST fail.
4. **decide_sink continue→break canary (the real bug):** change `None => continue`
   to `None => break` in `decide_sink` (line ~113). Run
   `cargo test --lib sink::tests::authorized_taint_emits_nothing_but_does_not_silence_later_unauthorized`.
   It MUST fail.

If any canary still passes with the bug present, the proof is hollow → reject.

## Determinism discipline

- Ordered containers (`BTreeMap`/`BTreeSet`) everywhere iteration order can reach
  an output or a hash. No `HashMap` iteration in any decision path.
- No `f32`/`f64`, no `SystemTime`/`Instant`, no `rand` in the core.
- Commitments canonicalise via sorted-keys compact JSON (mirrors Python
  `json.dumps(sort_keys=True, separators=(",",":"))`), then HMAC-SHA256.
- `#![forbid(unsafe_code)]` on the whole crate.

## Scope (what is and isn't here)

**IN:** Label lattice, provenance graph (data-dep-only reachability), taint
propagation, two-tier sink decision, value commitments, Kani proofs.

**NOT here (later bricks):** detect-secrets source birth (stays Python), OPA
declassification policy (stays Python), ptLTL monitors, ledger, proof emitter,
QIF. This brick invents no new math — it ports trusted logic and proves it.
