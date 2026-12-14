# Qadar — Deterministic Temporal Verification for AI Agent Trajectories

> **Pivot Branch (`pivot/temporal-verifier`).** The previous ToolGuard MCP proxy and offline taint-tracking codebase is permanently archived at git tag `archive/v1.3-toolguard-qadar` on `master`.

## Why This Exists

Inline agent firewalls (`agentgateway`, Docker MCP Gateway, OS sandboxes, Claude Code hooks) evaluate **one tool call at a time**. LLM-as-a-judge evals are slow, non-deterministic, and expensive in CI.

Neither reliably enforces **stateful, multi-step ordering contracts per entity**, such as:
- Never call `issue_refund(order_id=X)` without a prior passing `verify_user(order_id=X)`.
- Never call `deploy(service=X)` after `run_tests(service=X)` failed with no passing test in between.
- Flag coding-agent sessions where an agent edits files after the last test run, or executes a privileged/destructive action immediately after untrusted input or context compaction.

**Qadar** is pivoting to become a razor-focused, embeddable **Past-Time First-Order Linear Temporal Logic (Past-Time FO-LTL)** verifier for multi-step AI agent trajectories:
- **`#![forbid(unsafe_code)]` Rust engine (`qadar-core/`)** compiled to Python via **PyO3 / maturin** (and future WASM/CLI single binary).
- **Real Kani formal verification:** proving semantic equivalence between the bounded-memory streaming automaton and a declarative reference evaluator, plus entity non-interference and fail-closed eviction safety.
- **Zero-LLM deterministic assertions** for `pytest`/CI gates, coding-agent transcript audits (`~/.claude/projects/*.jsonl`), OpenTelemetry GenAI (`gen_ai.*`) traces, and security benchmarks (`AgentDojo`).

---

## Current Clean Baseline

Everything obsolete (MCP proxy, regex classifier, OPA Rego policies, offline argument-only taint engine, unsigned ledger, landing pages, and demos) has been removed from this branch. What remains is the clean starting point:

```text
qadar/
  domain.py          # Minimal canonical event & finding dataclasses
  monitor.py         # Python reference baseline (C1–C3, entity-key isolation, witness traces)
qadar-core/
  Cargo.toml         # #![forbid(unsafe_code)] Rust + PyO3 (abi3) crate scaffold
  src/lib.rs         # Thin PyO3 entrypoint
  src/proofs/mod.rs  # Kani proof harness scaffold (real stateful targets only)
tests/
  test_qadar_monitors.py  # Reference temporal monitor + entity isolation + witness tests
```

---

## Quick Verification

```bash
# Python reference monitors
pytest -q

# Rust core unit tests & lints
cd qadar-core
cargo test
cargo clippy --all-targets -- -D warnings
```

---

## Next Exploration & Validation Spikes

1. **Spike 1 — Canonical Trace IR (≤12 fields) + Real Trace Audit:** inspect real Claude Code JSONL (`~/.claude/projects/*.jsonl`), OTLP `gen_ai.*` spans, and `AgentDojo` logs to validate what fields are reliably present (tool calls, error statuses, entity IDs, compaction boundaries, approval turns).
2. **Spike 2 — Real Kani Equivalence Proof:** implement a fixed-capacity Rust Past-Time FO-LTL core (`Once`, `Since`, `Historically`, entity-indexed) and prove in `cargo kani` (<60s) that the streaming monitor matches a brute-force reference evaluator on every symbolic trace up to length `k`, catching injected off-by-one and cross-entity bugs.
3. **Spike 3 — Ergonomic Rule DSL + Built-In Policy Pack:** compile human-readable TOML rules (`forbid ... unless previously ...`) to the Rust AST and ship a 30-second CLI check over real coding-agent transcripts and `pytest` trajectories.

## License

Apache 2.0. See [LICENSE](LICENSE).
