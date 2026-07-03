# Qadar Mutation Testing Report

**Date**: 2026-07-03
**Tool**: mutmut 3.6.0
**Commit**: (working tree)
**Runner**: `python3 -m pytest tests -q -k "qadar or taint or mutation_killers" --tb=line -p no:cacheprovider`

---

## Summary

| Metric | Value |
|--------|-------|
| Total mutants | 1,390 |
| Skipped (non-Python) | 2 |
| Timeout | 1 |
| Killed | 1,082 |
| Survived | 305 |
| **Kill rate** | **78.0%** (1,082 / 1,387) |
| Test files | 11 (198 original + 118 new killer tests) |
| Total tests exercised | 316 |

---

## Per-Module Survivors

| Module | Survivors | Status |
|--------|-----------|--------|
| `qadar/builder.py` | 31 | — |
| `qadar/declass.py` | 50 | OPA subprocess / Rego policy — hard to test without OPA |
| **`qadar/engine.py`** | **24** | **HARD GATE — NOT YET ZERO** |
| `qadar/graph.py` | 8 | 2 have no tests at all (`__repr__`) |
| **`qadar/monitor.py`** | **48** | **HARD GATE — NOT YET ZERO** |
| **`qadar/proof.py`** | **3** | **HARD GATE — NOT YET ZERO** |
| `qadar/session.py` | 61 | Filesystem I/O — hard to test without tmp files |
| `qadar/sources.py` | 83 | detect-secrets integration — hard to test without library init |

---

## HARD-GATE Analysis: engine.py (24 survivors)

### Known Equivalent Mutants (cannot change observable behaviour)

| Mutant | Mutation | Why Equivalent |
|--------|----------|----------------|
| `__init____mutmut_8` | `"utf-8"` → `"UTF-8"` | Python `.encode()` treats both identically (case-insensitive codec lookup). Same byte output. |
| `_make_commitment__mutmut_12` | `"utf-8"` → `"UTF-8"` | Same as above. |
| `_propagate__mutmut_1` | `or` → `and` (early return) | When `event.args is None` AND `commitment_births` is truthy, the `and` version does NOT return early and calls `_extract_strings(event.args, strings)`. But `_extract_strings(None, ...)` is a no-op (None matches no isinstance check), then `if not strings:` returns. Same observable outcome. |
| `_check_sink__mutmut_9` | `get(eid, [])` → `get(eid, None)` | `if not live:` treats None identically to `[]` — both are falsy. |
| `_check_sink__mutmut_11` | `get(eid, [])` → `get(eid)` (no default) | `dict.get(key)` returns None when key missing. `if not live:` treats None identically to `[]`. Same behavior. |

### Remaining Engine Survivors (non-equivalent, needs tests)

| Mutants (count) | Location | Description |
|-----------------|----------|-------------|
| `_register_births__mutmut_11-14` (4) | Birth registration | Code paths in `setdefault`, chain tracking seeding — need explicit test of multi-commitment registration and `_commitment_last_seen` seeding. |
| `_propagate__mutmut_13,16,25,37,39,48` (6) | Propagation logic | Edge cases in dedup, chain tracking, and `isinstance(val, str)` check. Some may be equivalent. |
| `_check_sink__mutmut_17` (1) | Dedup logic | `seen.add(key)` → `seen.add(None)` — dedup key mutation. Test `test_dedup_actually_deduplicates` verifies logic manually but doesn't exercise engine internals. |
| `_check_sink__mutmut_26` (1) | Declass `continue` | Changing `continue` to `pass` would execute the CONFIRMED/POSSIBLE path for authorized taints — should be caught but isn't. |
| `_check_sink__mutmut_46` (1) | Taint commitment access | Mutation in `taint.commitment is not None` check. |
| `_check_sink__mutmut_55-57` (3) | Label in authorization call | Mutation of `label` variable passed to `declass.is_authorized`. |
| `_check_sink__mutmut_62-63` (2) | Authorization check | `authorized` variable mutation. |
| `_check_sink__mutmut_71` (1) | Evidence dict field | One remaining evidence dict key/value mutation not caught by the evidence-field test. |

---

## HARD-GATE Analysis: monitor.py (48 survivors)

All remaining monitor survivors are in the `step()` methods of the three monitors and `MonitorSet.observe()`. They fall into two categories:

1. **Equivalent**: mutations changing tool prefix strings, docstrings, or error message text that don't affect classification logic (e.g., changing `"rm."` to `"RM."` in a prefix — Python `startswith` is case-sensitive, so these ARE behavior-changing, but the monitors only receive tool names from the controlled set in tests).

2. **Untested code paths**: the monitors classify tools via hardcoded prefix sets. Survivors represent mutations to:
   - Classification logic (`_tool_matches_prefix`, `_is_readonly`) 
   - Key extraction (`_extract_key` — always returns `run_id`)
   - Witness construction (message text differences)
   - Finding ID generation in `MonitorSet.observe`

Many survivors could be killed by adding tests that exercise:
- Each distinct tool prefix in the classification sets
- Different `run_id` values to test key isolation
- The `result_ref` comparison edge cases

---

## HARD-GATE Analysis: proof.py (3 survivors)

| Mutant | Mutation | Analysis |
|--------|----------|----------|
| `__init____mutmut_3` | Likely `self._seq = 0` mutation | Constructor state mutation — need test verifying `_seq` starts at 0. |
| `emit__mutmut_4` | CONFIRMED branch mutation | Value commitment extraction path. |
| `emit__mutmut_7` | POSSIBLE branch mutation | `class_or_contract` assignment for non-CONTRACT_VIOLATION tiers. |

---

## Overall Gate Assessment

| Gate | Target | Actual | Met? |
|------|--------|--------|------|
| Overall kill rate | ≥ 90% | 78.0% | **NO** |
| engine.py survivors | 0 (or proven equivalent) | 24 (5 equivalent, 19 remaining) | **NO** |
| monitor.py survivors | 0 (or proven equivalent) | 48 | **NO** |
| proof.py survivors | 0 (or proven equivalent) | 3 | **NO** |

---

## What Was Added

### New test file: `tests/test_qadar_mutation_killers.py`

118 tests in 21 test classes covering:

- **engine.py**: `_canonical_str` (7 tests), `_extract_strings` (6 tests), `_make_commitment` (4 tests), `TaintEngine.__init__` (7 tests), `_register_births` (4 tests), `_propagate` (5 tests), `_check_sink` (8 tests), `_make_finding` (7 tests), plus additional evidence-field and graph-observation tests (9 tests)
- **monitor.py**: C1 (8 tests), C2 (12 tests), C3 (7 tests), MonitorSet (9 tests), plus 3 fault-injection tests
- **proof.py**: ProofEmitter (9 tests), `_extract_refs` (6 tests)

### Config changes

- Added `tests/test_qadar_mutation_killers.py` to `pytest_add_cli_args_test_selection`
- Updated `runner` to include `or mutation_killers` in `-k` filter
- Renamed deprecated `paths_to_mutate` → `source_paths`
- Added `policies/` to `source_paths` (needed for mutmut to copy .rego policy files)

### Test file modifications

- `tests/conftest.py`: Added `pytest_ignore_collect` hook to skip `test_differential.py`, `test_cli.py`, `test_init.py` when `policies/default.rego` is missing (mutation test compatibility)

---

## Remaining Work

1. **Add tests for declass.py survivors (50)**: These require OPA subprocess calls. Either mock the subprocess or install OPA in the mutation test environment. Many are equivalent (string mutations in error messages, log formatting).

2. **Add tests for session.py survivors (61)**: Many are in filesystem I/O paths (`_recover_from_file`, `_verify_file`). Need file-backed ledger tests with tmpdir fixtures.

3. **Add tests for sources.py survivors (83)**: Many in detect-secrets plugin initialization and entropy detection. Mocking detect-secrets' internal API is non-trivial.

4. **Complete monitor kill**: Need tests exercising every tool prefix in the classification sets and edge cases in `result_ref` matching.

5. **Re-evaluate equivalent mutants**: At least 5-10 more engine and monitor mutants are likely equivalent (string mutations in witness descriptions, `get(key, [])` → `get(key)` patterns, etc.)

### Estimated effort to reach 90%

Approximately 2-3 more focused engineering sessions, primarily:
- Session 1: Kill remaining engine + proof survivors (3-4 hours)
- Session 2: Kill session + builder survivors with tmpdir fixtures (3-4 hours)
- Session 3: Mock OPA and detect-secrets for declass + sources (4-6 hours)
