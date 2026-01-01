# qadar-core — Rust + Kani + PyO3 Temporal Verification Core

`qadar-core` is the `#![forbid(unsafe_code)]` Rust kernel for Qadar's
Past-Time First-Order Linear Temporal Logic (Past-Time FO-LTL) verifier over
AI agent tool-call trajectories.

## Architecture Principles

- **Pure core, thin FFI:** all IR types, formula AST, streaming automaton, and
  minimal witness extraction live in pure Rust modules with zero PyO3
  dependency. `src/lib.rs` is strictly Python ↔ Rust translation.
- **CBMC-friendly data structures:** avoid heap-heavy sorted trees (`BTreeSet`)
  inside the Kani-verified hot path so bounded model checking stays fast.
- **Non-trivial formal proofs only:** Kani harnesses must verify stateful
  properties that can actually break in production:
  1. Streaming-vs-reference semantic equivalence on symbolic traces up to
     length `k`.
  2. Entity-key non-interference (`entity A` never alters `entity B`).
  3. Bounded-memory eviction monotonicity (eviction never suppresses a
     violation).

## Commands

```bash
# Pure Rust unit & property tests
cargo test --locked --manifest-path qadar-core/Cargo.toml

# Strict lints (native + wasm32)
cargo clippy --locked --manifest-path qadar-core/Cargo.toml --all-targets -- -D warnings
cargo clippy --locked --manifest-path qadar-core/Cargo.toml --target wasm32-unknown-unknown --no-default-features --features wasm -- -D warnings

# Build the unified Python + Rust abi3 wheel from the repository root
maturin build --release --locked --out dist
pip install --force-reinstall --no-deps dist/qadar-*.whl

# Formal verification (requires cargo-kani)
cargo kani --manifest-path qadar-core/Cargo.toml
```
