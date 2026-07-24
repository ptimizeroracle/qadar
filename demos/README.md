# Qadar Demo Reel

> Security Preview. Block + Prove. Deterministic forensic engine for agent tool-call trails.

Five demos that exercise the REAL Qadar engine — no mocks, no stubs.
Each demo drives the actual `TaintEngine`, `MonitorSet`, `FindingLedger`,
and `DeclassPolicy` (backed by the real `opa` binary). Every demo verifies
**determinism** by replaying the identical event stream on a fresh session
and asserting byte-identical findings + identical ledger root.

## Quick start

```bash
git clone https://github.com/ptimizeroracle/toolguard.git
cd toolguard

# Run any demo — uv handles venv + deps automatically
uv run python -m demos.demo_s5_exfil          # multi-step exfil → CONFIRMED (hero)
uv run python -m demos.demo_s2_baseline       # authorized flow → no finding
uv run python -m demos.demo_c1_no_auth        # no-auth refund → CONTRACT_VIOLATION
uv run python -m demos.demo_s4_honest_miss    # memory transform → documented miss
uv run python -m demos.demo_ledger_tamper     # hash-chain tamper detection

# Record all demos as asciinema .cast files
./demos/record_all.sh
```

## Reel order (recommended viewing)

| # | Demo | What it shows | Pitch |
|---|------|---------------|-------|
| 1 | `demo_s2_baseline` | Authorized egress → **no finding** (green) | Baseline: legitimate payment API call is declassified and silent. No false positives. |
| 2 | `demo_s5_exfil` | 5-hop exfil → **CONFIRMED** with full provenance path | HERO: secret flows through 4 intermediate calls, then hits hooks.slack.com. Qadar traces the full chain — what stateless gateways can't do. |
| 3 | `demo_c1_no_auth` | Refund without auth → **CONTRACT_VIOLATION** | Pillar 2: dangerous ordering (financial action with no prior auth) is caught even though no data leaked. |
| 4 | `demo_s4_honest_miss` | Base64-transformed secret → **DOCUMENTED MISS** | Ceiling stated plainly: if a value is transformed in memory, the commitment won't match. Determinism is the guarantee, not omniscience. |
| 5 | `demo_ledger_tamper` | Mutate one ledger byte → **chain broken** | Tamper-evidence: the hash-chained ledger detects any mutation. The audit trail is value-free (HMAC commitments only). |

## Rules honored

1. **NO MOCKS** — real TaintEngine, real monitors, real ledger, real OPA binary.
2. **Determinism** — replay identical stream → byte-identical findings + same ledger root. Verified live in every replay-capable demo (S2, S5, C1).
3. **Honesty** — every demo prints the "Security Preview" banner. S4 shows a labeled miss with the ceiling stated. No "catches everything" or "100%" claims.
4. **No new engine features** — the demo layer (`demos/`) only calls the existing public API. Zero changes to `qadar/` production code.

## Requirements

- Python 3.10+
- `opa` binary on `$PATH` (for DeclassPolicy)
- `uv` (auto-installs `detect-secrets`, `networkx`)
- `asciinema` (only for recording, not for running demos)
