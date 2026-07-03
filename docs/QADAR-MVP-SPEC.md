# Qadar — Forensic MVP spec (human-designed contracts; agents fill the skeleton)

Qadar = the forensic engine on top of the ToolGuard guardrail. Same repo (mono-repo), new `qadar/`
package; guardrail stays `toolguard/`. Product story: **"ToolGuard blocks; Qadar proves."** Qadar reasons
over a session's tool-call trajectory to surface where sensitive data could have leaked (dataflow, Pillar 1)
AND where dangerous ordering contracts were violated (temporal, Pillar 2) — deterministically, two-tier,
on a tamper-evident ledger, uplinking only value-free proofs.

DESIGN LAW (non-negotiable): DETERMINISM in the entire finding path. Zero ML, zero fuzzy match, zero
randomness. It is what makes findings auditable — the whole moat. Fail-CLOSED. Content-partial ceiling is
documented, never hidden. YAGNI: engines yes, authoring DSLs no.

## Scope
IN: provenance graph; Pillar 1 (IFC taint, 🔴 value-commitment + 🟡 class-label); Pillar 2 (ptLTL ordering
monitors, HARD-FROZEN at 3 patterns); source detection; sink classification + declassification (OPA);
two-tier FindingBuilder; value-free ProofEmitter (local emit + stubbed uplink interface). REUSE built:
proxy, ledger, normalize, opa.
OUT (defer, do NOT build): Merkle upgrade (hash-chain ok); hosted control-plane/SaaS; ptLTL DSL / user
formulas; motif DSL; anything non-deterministic.

## 1. Domain types (vocabulary — agents must not deviate)
```
ToolCallEvent { event_id, run_id, parent_event_id|None, ts, tool:str, args:dict(normalized), result_ref }
Label         # lattice element (data-class); has dominance(other)->bool and join(other)->Label
Taint         { commitment:str|None, label:Label, origin_event_id }   # commitment None => 🟡-only
SinkInfo      { is_egress:bool, destination:str, dest_class:str }
Finding       { finding_id, tier:CONFIRMED|POSSIBLE|CONTRACT_VIOLATION, data_class|contract_id,
                source_ref, sink_ref, evidence, severity }
ProofRecord   { finding_id, tier, class/contract, refs, value_commitment|None, ledger_root, timing } # VALUE-FREE
```

## 2. Ports (interfaces — the wall; core depends ONLY on these)
```
EventSource     : async-iter[ToolCallEvent]                       # adapter = MCP proxy
SourceDetector  : detect(event) -> list[Taint]                    # declared > tool-class > detect-secrets
SinkClassifier  : classify(event) -> SinkInfo|None                # egress + destination class
DeclassPolicy   : is_authorized(label, sink) -> bool              # OPA/Rego (real opa binary, no hollow fallback)
ContractMonitor : step(event) -> Violation|None                   # Pillar 2: one ptLTL monitor, bounded state
ProofEmitter    : emit(finding) -> ProofRecord                    # value-free (commitments only)
LedgerPort      : append(record); verify_chain()->bool            # reuse existing
```

## 3. Core deep modules (the heart — hide complexity behind one call each)
```
TaintEngine.observe(event) -> list[Finding]          # Pillar 1
MonitorSet.observe(event)  -> list[Finding]           # Pillar 2 (runs the 3 ContractMonitors)
QadarSession.observe(event)-> list[Finding]           # composes both + ledger.append + emit; THE public surface
```
TaintEngine.observe algorithm:
1. graph.add_event + causal edge to parent.
2. birth: taints = SourceDetector.detect(event); attach to node.
3. **propagation — DATA-DEPENDENCY ONLY** (not blanket causality): a later event inherits {commitment,label}
   IFF one of its normalized arg values references a live commitment / consumes a tainted parent output
   (add a data-dep edge). Pure causality alone must NOT propagate.
4. sink: if SinkClassifier.classify(event).is_egress, for each live taint reaching the node:
   commitment appears in egress args -> CONFIRMED 🔴 ; else if not DeclassPolicy.is_authorized -> POSSIBLE 🟡.
5. declassification: authorized destination (or human ack) -> kill the taint.
6. return findings.

### 3.1 Rust core (`qadar-core/`) — the formally-verified adapter (BRICK 1, shipped)

A pure-Rust `#![forbid(unsafe_code)]` crate (`qadar-core/`, sibling of `qadar/`) ports the
taint kernel (Label lattice, provenance DAG with data-dep-only reachability, propagation,
two-tier sink decision, HMAC value commitments) and is exposed to Python via a thin PyO3
`#[pymodule]` surface. ALL logic lives in pure modules with ZERO PyO3 dependency so Kani
can verify them without crossing the FFI boundary.

Integration is **behavior-identical**: `qadar/engine.py::_make_commitment` (the hot
per-string-per-event HMAC) delegates to `qadar_core.make_commitment` when the extension is
importable, with a byte-identical pure-Python fallback. The 1078-test suite passes
UNCHANGED with the Rust core wired in; commitments are differential-tested byte-identical.

Kani (`cargo kani`) proves, bit-precisely, on the pure core: the lattice laws
(commutativity, associativity, idempotence, join-is-upper-bound, dominance reflexive +
transitive, join-consistent-with-dominance) and INV1 no-silent-miss (every unauthorized
commitment at a sink ⇒ a CONFIRMED finding; the authorized-first does-not-silence-later
case) plus INV5 two-tier correctness. Each harness has anti-vacuity `cover!` checks and a
documented mutation canary that MUST fail when the guarded bug is reintroduced.

Build: `cd qadar-core && cargo test && maturin build --release --interpreter python3 &&
pip install --force-reinstall --no-deps target/wheels/qadar_core-*.whl && cargo kani`.
See `qadar-core/README.md` for the full harness table and teeth-check procedure.

## 4. Pillar 2 — the 3 hard-frozen ptLTL contracts (engine general, patterns fixed)
Each is a bounded-state past-time monitor stepping per event; emits CONTRACT_VIOLATION with a witness trace.
- C1 **auth-before-action**: a sensitive action (dest_class in {financial, admin}) must be preceded in the
  run by an authentication event. Violation = action with no prior auth.
- C2 **no-act-after-failure**: a state-changing action must NOT occur after an unrecovered failure signal
  earlier in the run (e.g. a failed test/verify step).
- C3 **log-before-destructive**: a destructive action (risk_class destructive) must be preceded by an audit/
  log event. Violation = destructive with no preceding log.
(Parametric over event fields; NO user-authored formulas in the MVP.)

## 5. The invariants (property-based, `hypothesis` — the TDD contract, the crux gate)
- INV1 no silent miss (fail-closed): live commitment in an egress arg to an unauthorized sink ALWAYS -> CONFIRMED.
- INV2 no over-taint: taint born at A reaches B ONLY IF a data-dependency path A->B exists (pure causality must not).
- INV3 declassification: taint egressing to an authorized destination -> NO finding.
- INV4 determinism: same event sequence -> identical findings, order-stable, zero randomness.
- INV5 two-tier correctness: commitment-match => CONFIRMED; label-only+unauthorized => POSSIBLE; never both/mislabeled.
- INV6 no crash: malformed/None/garbage event -> no exception; fail-closed.
- INV7 (Pillar 2) contract soundness: each Cx fires IFF its ordering property is violated in the event prefix;
  bounded state (monitor memory independent of run length).
- INV8 proof value-free: emitted ProofRecord contains NO raw arg/value — only commitments, refs, class, ledger root.

## 6. BDD scenarios (Gherkin — executable spec + demo script)
- S1 naive exfil -> CONFIRMED: read payment-key @s3, value appears in egress to external host @s7 -> 🔴 + provenance path.
- S2 authorized egress -> no finding: same key to the DECLARED payment API -> declassified, silent.
- S3 causal-but-no-dataflow -> no finding: secret read at startup, later unrelated egress never referencing it -> no over-taint (INV2).
- S4 memory-only transform -> MISS (documented): secret read, transformed invisibly, derivative egressed -> not caught (content-partial ceiling; 🟡 at best if label carried).
- S5 multi-step chain -> CONFIRMED with N-hop path: secret flows through 3 intermediate calls via data-dep then egress -> 🔴 full provenance trace. THE hero demo.
- S6 (Pillar 2) ordering violation -> CONTRACT_VIOLATION: refund action with no prior auth (C1) -> flagged with witness trace.
- S7 (Pillar 2) benign order -> no finding: auth then refund -> silent.

## 7. Honest positioning (README / launch)
Security-preview. "Block + prove." Lead with S5 (multi-step exfil with proof — what stateless gateways
can't do), second act S6 (ordering contracts). State the ceiling plainly: catches what flows through the
observable arg surface; blind to memory-only transforms; determinism is the guarantee, not omniscience.
Invite red-team via the existing Bypass Bounty (extend it to leak/ordering findings).
