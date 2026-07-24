# Qadar Demo Reel

> Security Preview. Block + Prove. Deterministic forensic engine for agent tool-call trails.

Five demos that exercise the REAL Qadar engine — no mocks, no stubs.
Each demo drives the actual `TaintEngine`, `MonitorSet`, `FindingLedger`,
and `DeclassPolicy` (backed by the real `opa` binary). Every demo verifies
**determinism** by replaying the identical event stream on a fresh session
and asserting byte-identical findings + identical ledger root.

## Quick start

```bash
cd /root/projects/toolguard   # (or your clone)
pip install -e .

# Run individual demos
python3 -m demos.demo_s2_baseline       # authorized flow → no finding
python3 -m demos.demo_s5_exfil          # multi-step exfil → CONFIRMED (hero)
python3 -m demos.demo_c1_no_auth        # no-auth refund → CONTRACT_VIOLATION
python3 -m demos.demo_s4_honest_miss    # memory transform → documented miss
python3 -m demos.demo_ledger_tamper     # hash-chain tamper detection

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

## Architecture

```
demos/
├── _runner.py             # Shared harness: event factory, ANSI output, replay()
├── demo_s2_baseline.py    # S2: authorized flow → no finding
├── demo_s5_exfil.py       # S5: 5-hop multi-step exfil (HERO)
├── demo_c1_no_auth.py     # C1: refund without auth → CONTRACT_VIOLATION
├── demo_s4_honest_miss.py # S4: base64 transform → documented miss
├── demo_ledger_tamper.py  # Hash-chain tamper-evidence
├── record_all.sh          # asciinema automation (records all 5)
└── README.md              # this file
```

## What each demo proves

**S2 (no false positive):** When a secret flows to a DECLARED authorized
destination (`https://api.paymentprocessor.com`), the DeclassPolicy
authorizes it via real OPA/Rego and the engine emits zero findings.
This is the negative-control counterpart to S1/S5.

**S5 (the hero):** A secret passes through `transform.upper → db.cache →
file.write → http.post`. The engine traces the FULL 5-hop data-dependency
path `[s1, s2, s3, s4, s5]` and emits a CONFIRMED finding with a value-free
HMAC commitment. The sink is a realistic webhook
(`hooks.slack.com/services/...`) — this is what real exfil looks like.
Stateless gateways see only the final HTTP POST; Qadar proves the chain.

**C1 (ordering contract):** `refund.process` with no prior `auth.*` event
fires a CONTRACT_VIOLATION from Pillar 2's C1 monitor (auth-before-action).
The witness trace shows exactly why: "no prior auth event observed." This
is a different class of detection — not data leakage, but dangerous
ordering.

**S4 (honest ceiling):** The agent base64-encodes the secret in memory and
egresses the encoded form. The encoded string has a different HMAC
commitment — Qadar cannot match it. We label this as a **DOCUMENTED MISS**
(content-partial ceiling). A negative control proves the engine IS alive:
egressing the raw secret to the same sink fires CONFIRMED.

**Ledger tamper:** Every finding is appended to a SHA-256 hash-chained
ledger. Mutating a single byte of any record breaks the chain —
`verify_chain()` returns False. The proof records that cross the trust
boundary carry only HMAC commitments and structural refs — never raw
arg values.

## Requirements

- Python 3.10+
- `opa` binary on `$PATH` (for DeclassPolicy)
- Dependencies: `detect-secrets`, `networkx` (installed via `pip install -e .`)
- `asciinema` (only for recording, not for running demos)
