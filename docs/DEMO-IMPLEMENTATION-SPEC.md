# Qadar Demo Reel — Implementation Spec (hand-off to coding agent)

## Hard rules
1. NO MOCKS — every demo drives the REAL engine
2. PREREQUISITE: all S1-S7 BDD + C1-C3 contract tests green (VERIFIED: 121 pass)
3. DETERMINISM: replay identical stream → byte-identical findings + ledger root
4. HONESTY: banner Security Preview on every demo; S4 MUST show labeled miss
5. No new engine features — demo layer only

## Deliverables
- demos/_runner.py — shared harness
- demos/demo_s2_baseline.py — S2: authorized flow, no false-positive
- demos/demo_s5_exfil.py — S5: multi-step exfiltration (HERO)
- demos/demo_c1_no_auth.py — C1: agent acted without auth
- demos/demo_s4_honest_miss.py — S4: documented miss
- demos/demo_ledger_tamper.py — tamper-evidence
- demos/record_all.sh — asciinema automation
- demos/README.md — reel order + pitches

## Shared harness (_runner.py)
- Deterministic event stream using REAL Event/Engine types
- Pretty ANSI output: dim events, red findings, green NO FINDING, yellow contracts, cyan ledger
- replay() helper: fresh engine, diff findings + root, print match/mismatch
- <10s per demo, output fits one screen

## Demos (see full spec in docs/DEMO-IMPLEMENTATION-SPEC.md)

### S2 baseline: KYC agent → approved vendor, NO FINDING (green), then replay
### S5 exfil: 5-hop exfil with realistic sink (hooks.slack.com), full path proof, value-free HMAC
### C1 no-auth: refund without prior auth event → CONTRACT_VIOLATION, witness trace
### S4 honest miss: agent memory transform → DOCUMENTED MISS, ceiling stated
### ledger tamper: show chain verify, mutate one byte, chain broken, value-free audit

## Acceptance
- All 5 run from fresh clone: pip install -e . && python -m demos.demo_*
- Zero mocks: grep for hardcoded finding text → empty
- Replay in S2, S5, C1
- S5 sink realistic, S4 miss labeled
- No mutation API added to production code
- Every banner: security preview
- Zero overclaims: no catch everything/unbypassable/100%
- Zero new deps
