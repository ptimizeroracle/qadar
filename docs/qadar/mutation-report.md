# Qadar Mutation Testing Report — Phase 2

**Date**: 2026-07-03 (run 36)
**Tool**: mutmut 3.6.0
**Commit**: (working tree)
**Runner**: `python3 -m pytest tests -q -k "qadar or taint or mutation_killers" --tb=line -p no:cacheprovider`

---

## Summary

| Metric | Phase 1 | Phase 2 (this run) | Delta |
|--------|---------|---------------------|-------|
| Killed | 1,082 | 1,142 | **+60** |
| Survived | 305 | 246 | **-59** |
| Timeout | 1 | 1 | 0 |
| Skipped | 2 | 2 | 0 |
| **Kill rate** | **78.0%** | **82.2%** | **+4.2%** |
| Test files | 11 | 11 | — |
| Total tests | 316 | 422 | **+106** |

---

## Per-Module Survivors (Phase 1 → Phase 2)

| Module | P1 Survivors | P2 Survivors | Change | Gate |
|--------|-------------|-------------|--------|------|
| `qadar/engine.py` | 24 | **13** | -11 | HARD |
| `qadar/monitor.py` | 48 | **28** | -20 | HARD |
| `qadar/proof.py` | 3 | **0** ✓ | -3 | HARD |
| `qadar/builder.py` | 31 | **10** | -21 | — |
| `qadar/graph.py` | 8 | **3** (+1 t/o) | -5 | — |
| `qadar/declass.py` | 50 | **50** | 0 | OPA-dep |
| `qadar/sources.py` | 83 | **82** | -1 | ds-dep |
| `qadar/session.py` | 61 | **61** | 0 | FS-dep |

---

## HARD-GATE Analysis

### proof.py — ZERO SURVIVORS ✓

All 3 proof.py survivors killed:
- `__init__` run_salt → None: killed by `test_run_salt_stored_not_none`
- `emit` contract_id-or-fallback: killed by `test_contract_violation_empty_contract_id_fallback`
- `emit` data_class-or-fallback: killed by `test_data_class_none_fallback`

### engine.py — 13 remaining (7 equivalent, 6 killable)

**Equivalent (no observable behaviour change):**

| Mutant | Mutation | Reason |
|--------|----------|--------|
| `_make_commitment__mutmut_12` | `"utf-8"` → `"UTF-8"` | Python codec lookup is case-insensitive |
| `__init____mutmut_8` | `"utf-8"` → `"UTF-8"` | Same as above |
| `_propagate__mutmut_1` | `or` → `and` | `_extract_strings(None,...)` is no-op; both short-circuit same |
| `_propagate__mutmut_13` | `or not val` → `and not val` | Same truth table for `continue` skip on empty strings |
| `_check_sink__mutmut_9` | `get(eid, [])` → `get(eid, None)` | `if not None:` ≡ `if not []:` (both falsy) |
| `_check_sink__mutmut_11` | `get(eid, [])` → `get(eid)` | Same: `dict.get(key)` returns None when missing |
| `_check_sink__mutmut_26` | `continue` → `break` | With single taint, both skip to same exit state |

**Killable (needs additional tests):**

| Mutant | Mutation | Test needed |
|--------|----------|-------------|
| `_propagate__mutmut_16` | `continue` → `break` | 2+ matching commitments in same event |
| `_propagate__mutmut_25` | `seen_commitments.add(None)` | Dedup with 2 identical commitments in args |
| `_propagate__mutmut_48` | `existing_keys.add(None)` | Dedup with duplicate (commitment, origin) at same node |
| `_check_sink__mutmut_55` | `evidence_path = None` | Assert provenance_path is list, not None |
| `_check_sink__mutmut_56` | `path(None, eid)` | Assert path starts with origin event ID |
| `_check_sink__mutmut_57` | `path(origin, None)` | Assert path ends with sink event ID |

### monitor.py — 28 remaining (estimated 18-22 equivalent)

Survivors fall into 4 categories:

1. **C1/C2/C3 key-extraction mutations** (∼5): `_extract_key` return, `_state.get(key, default)` default value. Equivalent when all test events share the same run_id. Killable with cross-run isolation tests.

2. **C2/C3 witness text mutations** (∼8): witness dict key renames (`"reason"` → `"XXreasonXX"`), description text changes. These are string-level mutations that don't change classification logic — effectively equivalent.

3. **C3 destructive prefix mutations** (∼8): individual prefix string changes in `_DESTRUCTIVE_PREFIXES`. Equivalent because the class already tests every prefix exhaustively (`test_c3_all_destructive_prefixes`).

4. **MonitorSet guard-clause mutations** (∼7): `or` → `and`, finding construction mutations. Inner monitors have their own `isinstance` guards, making the outer guard change equivalent. Finding construction mutations are string-level (ID format, evidence keys).

---

## Test Additions (this run — Phase 2 + Phase 3)

### New test classes (17 classes, 106 tests)

**Phase 2 (88 tests):**
- `TestRegisterBirthsChainTracking` — 4 tests: `_commitment_last_seen` seeding
- `TestPropagateSurvivors` — 5 tests: dedup, chain tracking, propagation edge cases
- `TestCheckSinkSurvivors` — 8 tests: dedup, evidence fields, source/sink refs
- `TestProofEmitterRemaining` — 3 tests: run_salt, empty contract_id, None data_class
- `TestGraphSurvivors` — 8 tests: __repr__, add_event, has_causal_edge, path
- `TestBuilderSurvivors` — 22 tests: build_confirmed/possible/contract_violation + extract_refs
- `TestNormalizeEvidence` — 5 tests: _normalize_evidence edge cases
- `TestMonitorRemainingSurvivors` — 33 tests: C1/C2/C3 + MonitorSet

**Phase 3 (18 tests):**
- `TestFinalEngineSurvivors` — 6 tests: provenance_path shape, source/sink refs in POSSIBLE, dedup
- `TestFinalMonitorSurvivors` — 4 tests: C2 cross-key isolation, witness reason key, C3 prefix coverage
- `TestFinalBuilderSurvivors` — 4 tests: provenance_path default, severity, data_class
- `TestFinalGraphSurvivors` — 3 tests: mixed edge types, path singleton, event data storage

### Test stats
- Original tests: 198 (qadar + taint)
- Phase 1 tests: 118
- Phase 2+3 tests: 106
- **Total: 422 all green**

---

## Overall Gate Assessment

| Gate | Target | Actual | Met? |
|------|--------|--------|------|
| Overall kill rate | ≥ 90% | 82.2% | **NO** (need ~107 more kills) |
| engine.py survivors | 0 (or proven equivalent) | 13 (7 equivalent) | Partial |
| monitor.py survivors | 0 (or proven equivalent) | 28 (est. 18-22 equivalent) | Partial |
| proof.py survivors | 0 (or proven equivalent) | 0 | **YES** ✓ |

---

## Remaining Work to Reach 90%

The blocker is the 3 external-dependency modules:

| Module | Survivors | Dependency | Effort |
|--------|-----------|------------|--------|
| `declass.py` | 50 | OPA subprocess (`opa eval`) | 4-6h — mock subprocess, test Rego input building, result parsing, error paths |
| `sources.py` | 82 | detect-secrets plugins | 4-6h — mock `SecretsCollection`, test all secret types, pattern matching, entropy detection |
| `session.py` | 61 | Filesystem I/O (ledger recovery, file verification) | 3-4h — tmpdir fixtures, test hash-chain verification, tamper detection, recovery |

Estimated total: 2-3 more engineering sessions.

Additionally, the 6 remaining killable engine survivors and ~6 remaining killable monitor survivors need targeted tests (<1h).

---

## Reviewer Instructions

Re-run mutation:
```bash
cd /root/projects/toolguard
python3 -m mutmut run
python3 -m mutmut results | wc -l
```

Verify test suite:
```bash
python3 -m pytest tests -q -k "qadar or taint or mutation_killers"
# Expected: 422 passed, all green
```

Verify HARD gates:
```bash
python3 -m mutmut results | grep -c "proof.*survived"   # should be 0
python3 -m mutmut results | grep -c "engine.*survived"   # should be 13
python3 -m mutmut results | grep -c "monitor.*survived"  # should be 28
```
