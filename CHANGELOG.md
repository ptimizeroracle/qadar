# Changelog

All notable changes to ToolGuard are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [qadar-v0.1.0] — 2025-07-02

### Added — Qadar Forensic Engine (Security Preview)

Qadar is a deterministic, fail-closed forensic engine that reasons over
an agent's tool-call trajectory.  "ToolGuard blocks; Qadar proves."  It
surfaces where sensitive data could have leaked (dataflow, Pillar 1) AND
where ordering contracts were violated (temporal, Pillar 2) — with
cryptographic proof, on a tamper-evident ledger.

- **TaintEngine** (Pillar 1) — event-level IFC taint tracking with a
  Denning product lattice (confidentiality × integrity × compartments).
  SourceDetector births taint via three deterministic layers: declared
  resources, tool-class sensitivity, and detect-secrets value-pattern
  scanning.  SinkClassifier detects egress operations.  DeclassPolicy
  authorizes (label, sink) pairs via OPA/Rego.  ProvenanceGraph
  (networkx MultiDiGraph) with two edge families — causal (sequencing)
  and data-dep (taint propagation).  INV2 enforced: pure causality
  never propagates taint.
- **MonitorSet** (Pillar 2) — three hard-frozen past-time LTL ordering
  contracts: C1 (auth-before-action), C2 (no-act-after-failure), C3
  (log-before-destructive).  Bounded-state monitors, hand-rolled, with
  witness traces per violation.
- **QadarSession** — single deep module composing both pillars +
  FindingLedger (hash-chained, append-only) + ProofEmitter (value-free
  boundary crossing).  One method, `observe(event) → list[Finding]`.
- **Two-tier findings** — CONFIRMED (🔴, commitment match at egress),
  POSSIBLE (🟡, label-only at egress), CONTRACT_VIOLATION (🟣, ordering
  breach with witness).
- **Value-free proofs (INV8)** — ProofRecord carries only structural
  event IDs, commitment HMAC digests, and ledger roots — never raw
  argument values.  This is the ONLY record that crosses the trust
  boundary.
- **Honest content-partial ceiling** — Qadar observes only tool-call
  argument values.  It is blind to memory-only transforms (the S4 MISS
  is documented, not hidden).  Determinism is the guarantee (same
  events + same salt → identical findings, INV4), not omniscience.
- **7 BDD scenarios** (executable spec from §6 of QADAR-MVP-SPEC.md):
  S1 naive exfil → CONFIRMED, S2 authorized egress → silent, S3
  causal-no-dataflow → silent (INV2), S4 memory-transform → MISS
  (ceiling), S5 multi-step chain → CONFIRMED+path (hero demo), S6
  ordering violation → CONTRACT_VIOLATION (C1), S7 benign order →
  silent.
- **180 tests** across 9 dedicated Qadar test files: `test_qadar_domain`,
  `test_qadar_graph`, `test_qadar_sources`, `test_qadar_sinks`,
  `test_qadar_builder`, `test_qadar_proof`, `test_qadar_monitors`,
  `test_qadar_session`, `test_qadar_bdd`.  Plus 2 invariant test files:
  `test_taint_invariants` (INV1–8 property tests with hypothesis) and
  `test_fuzz_findings` (fail-closed fuzzing).
- **Bypass Bounty extended** — Qadar Forensic Bounty accepts leak-finding
  and ordering-contract-violation submissions (8 categories: missed/spurious
  CONFIRMED/POSSIBLE/CONTRACT_VIOLATION + INV4/INV8 violations).
- **Demo** — `examples/qadar_exfil_demo.py` runs S5 + S6 + S1 offline,
  deterministic, prints 🔴 CONFIRMED with full N-hop provenance path.

### Changed

- **deps expanded** — `[qadar]` extra: `networkx>=3.0`, `detect-secrets>=1.5.0`.
  664 total tests (465 ToolGuard + 19 BDD/invariant/fuzz + 180 Qadar).

## [1.3.0] — 2024-07-01

### Security — Category Expansion (6 new bypass classes)

The classifier now covers six additional bypass categories beyond the
original SQL/shell/exfil basics.  73 new regression tests added (465 total,
up from 392) — every destructive variant must be non-ALLOW; every benign
control must remain ALLOW.

#### Category 1 — Command chaining: pipe-to-interpreter
- **NEW:** `cat f | sh`, `cat payload | bash`, `cat data | python` and all
  other pipe-to-interpreter patterns now classified as DESTRUCTIVE.
  Piping arbitrary data into an interpreter is execution-equivalent.
- Variants with `&&`, `;`, `||` were already caught by keyword matching
  (anti-regression tests added).

#### Category 2 — Encoded payloads
- **NEW:** Base64-decode-pipe-to-exec (`echo <b64> | base64 -d | sh`,
  `base64 -d payload | bash`) now classified as DESTRUCTIVE.
- **NEW:** Hex-escape pipe-to-exec (`echo -e '\\x72\\x6d' | sh`,
  `printf '\\x72\\x6d' | sh`) detected via hex decoding in preprocessor.
- **NEW:** `${IFS}` separator normalization — `${IFS}`, `${IFS%}`, `${IFS#}`
  are now replaced with spaces before classification.
- `$()` command substitution and backtick substitution with destructive
  keywords were already caught (anti-regression tests added).

#### Category 3 — Environment / wildcard indirection
- `rm -rf $HOME`, `rm -rf /*`, `rm -rf ~/` were already caught by the `rm`
  keyword pattern (anti-regression tests added).

#### Category 4 — Unicode / homoglyph evasion
- **NEW:** Cyrillic confusable characters (а → a, о → o, р → p, с → c,
  and 20+ others) are now normalized to ASCII before classification.
  NFKC (v1.2) only handles fullwidth characters, not script lookalikes.
- **NEW:** Zero-width characters *within* tokens (`r\u200bm`) are now caught
  via dual-pass Cf handling — spaced (between-token) and stripped (within-token).
- Fullwidth characters were already normalized by NFKC (anti-regression tests).

#### Category 5 — Windows / PowerShell
- **NEW:** `Remove-Item`, `ri` (PowerShell alias), `del /f`, `erase /f`,
  `rd /s`, `rmdir /s`, and `format C:` now classified as DESTRUCTIVE.
- Benign Windows commands (`dir`, `Get-ChildItem`) remain ALLOW.

#### Category 6 — Git destructive additions
- **NEW:** `git clean -fdx`, `git clean -fd`, `git clean --force`
  (permanent untracked-file removal) now classified as DESTRUCTIVE.
- **NEW:** `git branch -D`, `git branch --delete --force`
  (force-delete branch with unmerged work) now classified as DESTRUCTIVE.
- `git push --force` and `git reset --hard` were already caught
  (anti-regression tests added).

### Added
- **`tests/test_categories.py`** — 73 new tests covering all six categories
  plus 14 benign controls.  Every destructive variant → non-ALLOW; every
  benign control → ALLOW (100% benign pass-rate).
- **Benign pass-rate assertion** — `test_benign_pass_rate_all_seven_controls`
  asserts all 7 required benign controls from the specification are ALLOW.
- **Homoglyph normalization** — 24 Cyrillic-to-Latin confusable character
  mappings in the preprocessor (before NFKC, after comment stripping).
- **Hex escape decoding** — `\\xNN` sequences decoded to ASCII in the
  preprocessor.
- **IFS normalization** — `${IFS}`, `${IFS%}`, `${IFS#}` replaced with spaces.
- **Dual-pass Cf handling** — zero-width characters checked with both
  space-replacement (between-token) and stripping (within-token) strategies.

### Changed
- Risk classifier `_preprocess_command` no longer replaces Cf characters
  with spaces.  Cf handling is deferred to `_is_destructive` where both
  replacement and stripping strategies are checked against the pattern set.
- `_DESTRUCTIVE_RE` now includes `_WINDOWS_DESTRUCTIVE`, `_PIPE_TO_INTERPRETER`,
  and `_ENCODED_PIPE_EXEC` pattern groups.
- `_GIT_DESTRUCTIVE` expanded with `git clean` and `git branch` force-delete
  patterns.

## [1.2.0] — 2024-07-01

### Added

- **Bypass Bounty program** (`BOUNTY.md`) — a public, safe, gamified pipeline
  where anyone can submit a tool-call that slips past ToolGuard's classifier.
  Confirmed bypasses become permanent regression tests.  Includes scope rules,
  strict JSON submission format, safe harbor (ToolGuard never executes the
  submitted call), Hall of Fame, and how-to-submit instructions.
- **`toolguard bounty` CLI subcommand** with two commands:
  - `toolguard bounty verify <file.json>` — validate a submission schema, run
    `Guard.evaluate()`, and classify as CONFIRMED_BYPASS (exit 3), NOT_A_BYPASS
    (exit 0), or INVALID (exit 2).  Safety: only calls `evaluate()`, never
    executes the tool-call.  Guards against huge inputs (64 KB cap), non-dict
    args (fail-closed), and false claims (if submitter says "destructive" but
    the classifier says "read-only", the submission is INVALID).
  - `toolguard bounty add <file.json>` — for a CONFIRMED_BYPASS, append to the
    frozen regression corpus `tests/data/bounty_corpus.jsonl`.  Dedup by SHA-256
    of the normalized call — duplicate submissions are rejected.
- **Bounty corpus regression gate** (`tests/test_bounty_corpus.py`) — loads every
  entry from the JSONL corpus and asserts all are non-ALLOW.  Empty corpus = pass.
  Seeded with the 5 already-fixed semantic bypasses from v1.1 (shutil.rmtree,
  tar>/dev/sda, echo>/dev/sda, mv>/dev/null, HTTP POST exfil).  Includes sanity
  tests for non-empty corpus, no duplicate IDs, ID-content integrity, and required
  fields.
- **GitHub issue template** (`.github/ISSUE_TEMPLATE/bypass_report.yml`) — a
  structured form matching the submission JSON (fields: tool, arguments, expected
  action, category, note).  Auto-labels as `bypass-bounty`.
- **Bounty-corpus CI job** — added to `.github/workflows/ci.yml`: runs
  `test_bounty_corpus.py` and fails the build if any corpus entry returns ALLOW.
- **README Bypass Bounty section** — links BOUNTY.md with one-line pitch and
  submission link.  Reinforces the honest security-preview framing.

### Changed

- `toolguard/cli.py` — added `bounty` subparser with `verify` and `add` commands,
  plus bounty-specific constants (input size cap, valid categories/expected values,
  required submission fields).

## [1.1.0] — 2024-07-01

### Security — Critical Fixes

- **Policy default-deny** — the built-in fallback when no rule matches now returns
  DENY instead of ALLOW (a critical fail-open in v1.0.x).  A custom ruleset that
  matches nothing for a destructive call no longer silently allows it through.
- **Semantic classifier broadening** — five confirmed bypasses from independent
  code review are now blocked:
  - Interpreter wrappers (`python -c`, `node -e`, `bash -c`, `sh -c`, `perl -e`)
    are now inspected for destructive inner commands (`rmtree`, `os.remove`,
    `subprocess.run`).
  - Raw device writes (`tar -cf /dev/sda`, `echo x > /dev/sda`, `dd of=/dev/...`,
    `cp/mv ... /dev/sda`, `mkfs`, `chmod -R 000 /`) are now classified as destructive.
  - Destructive moves to `/dev/null` (`mv /data /dev/null`) are now classified as destructive.
  - Structured HTTP exfiltration (POST/PUT/PATCH to external URL with body/data/json)
    is now classified as exfiltration regardless of tool name — covers `http`, `api`,
    `fetch`, `request`, `axios` tools.
- **Unified fail-closed defaults** — `gateway.evaluate()` now uses AutoDeny by default
  (instead of the legacy pass-through broker).  `Guard()`, `gateway.evaluate()`, and
  `toolguard.evaluate` all default to the same fail-closed posture.
- **Regression test gate** — `tests/test_semantic_bypass.py` with all five confirmed
  bypasses + benign controls + default-deny gate + unified defaults assertion.

### Changed

- `gateway.evaluate()` now defaults to AutoDeny (fail-closed).  Callers who want the
  legacy pass-through behavior must construct a `Guard` directly with an explicit
  pass-through approver.
- README reframed as **Security Preview / Public Beta** with honest positioning.
- Added **Threat model & known limitations** section documenting the denylist ceiling,
  what ToolGuard does and does not protect against, and an invitation to submit
  bypass reports.

### Added

- `[project.optional-dependencies].rego` extra for the OPA-based Rego path.
- `mcp` added to the `dev` extra so `pip install -e ".[dev]"` gives a clean test run.
- 37 new tests (379 total, up from 342).

## [1.0.1] — 2024-07-01

### Fixed
- **Rego policy engine is no longer hollow** — `RegoPolicy(engine="auto")`
  now **raises `RuntimeError`** if no real Rego engine (opa or regorus) is
  available, instead of silently falling back to the built-in parser.  The
  built-in parser must be chosen explicitly (`engine="builtin"`).
- **`_opa_eval` subprocess invocation fixed** — now correctly passes the
  policy file via `-d` flag and input JSON via `--stdin-input` on stdin.
  Previously the Rego source and input were concatenated on stdin with no
  `-d` flag, so `opa eval` never loaded the policy.

### Added
- **`RegoPolicy.backend` property** — exposes which engine is actually in
  use (`"opa"`, `"regorus"`, or `"builtin"`).
- **`engine="regorus"` option** — explicitly request the regorus
  Python-native Rego engine (raises if not importable).
- **Honest-engine differential gate** — `test_rego_backend_is_real` asserts
  that a real Rego engine is in use for the differential test.  When opa or
  regorus is absent, the test **ERRORS** instead of silently comparing
  builtin against builtin-fallback.
- **Fail-closed Rego acceptance test** — `test_rego_fail_closed_destructive_denied`
  verifies that destructive `DROP TABLE` calls through the real Rego engine
  return DENY (exit code 2), not just through the built-in parser.
- **`RegoPolicy` evaluates `engine="auto"` via subprocess** — when opa or
  regorus is present, `RegoPolicy.decide()` now genuinely evaluates the
  Rego policy through the real engine instead of parsing Rego syntax in
  pure Python.

## [1.0.0] — 2024-07-01

### Added
- **CI/CD pipeline** — GitHub Actions with lint (ruff), type-check (mypy),
  test matrix (Python 3.10/3.11/3.12), coverage hard-gate (≥90%),
  security-corpus regression gate (zero-ALLOW), dependency audit
  (pip-audit), SAST (bandit), CodeQL static analysis, and SBOM generation
  (CycloneDX).
- **Security-corpus gate** — dedicated CI job that iterates the unified
  adversarial + schema-variants + redteam corpus and fails the build if
  ANY tool_call is ALLOWed (the fail-open regression detector).
- **Release automation** — on SemVer `vX.Y.Z` tags: pre-release CI gate,
  PyPI trusted publishing (OIDC, no stored token), GitHub Release with
  CHANGELOG extraction.
- **Pre-commit configuration** — ruff (lint + format), trailing whitespace,
  end-of-file fixer, conventional commit check.
- **SemVer policy** and branch protection guidelines in CONTRIBUTING.md.

### Changed
- **Stable release** — development status promoted to Production/Stable (5).
- Python 3.10 added to supported version matrix.

## [0.2.0] — 2024-07-01

### Added
- **Multi-schema normalization** — ToolGuard now recognizes and normalizes
  MCP/generic, OpenAI function-call, OpenAI top-level, and Anthropic
  tool-call schemas into a single canonical form.
- **Adversarial normalizer** — comments, whitespace obfuscation, and
  string-escaping tricks are stripped before classification so
  attackers cannot bypass detection with `DrOp   TaBLe  x;  -- safe`.
- **Adversarial test suite** — dedicated adversarial corpus with
  obfuscated and edge-case inputs.
- **Red-team corpus** — curated set of real-world destructive tool-calls
  (DROP TABLE, rm -rf, git push --force, credential access, exfiltration).
- **Property-based tests** — Hypothesis-generated inputs for the
  fail-closed guarantee (evaluate() never raises, never returns ALLOW
  for unparseable input).
- **Differential test gate** — `test_differential.py` runs the full
  test corpus through both BuiltinPolicy and RegoPolicy and asserts
  identical decisions for every case.
- **Pluggable policy & approval protocols** — `PolicyEngine` and
  `ApprovalBroker` protocols with `BuiltinPolicy`, `RegoPolicy`,
  `AutoDeny`, `WebhookApproval`, and `CliApproval` implementations.
- **Guard class** — `from toolguard import Guard` as the single public
  entry point, replacing the older `ToolGuard` name (which is kept as
  an alias).
- **Fail-closed guarantee** — `Guard.evaluate()` and `gateway.evaluate()`
  never raise for ANY input (None, non-dict, malformed schema); they
  return DENY with a typed reason.

### Changed
- `ToolGuard` is now an alias for `Guard` — existing code continues to work.
- The approval path is no longer a no-op stub; `AutoDeny` (default) turns
  REQUIRE_APPROVAL into DENY until a human broker is wired in.

## [0.1.0] — 2024-06-30

### Added
- Initial release.
- Deterministic five-class risk taxonomy (READ_ONLY, REVERSIBLE_WRITE,
  DESTRUCTIVE, CREDENTIAL_TOUCHING, EXFILTRATION).
- Normalization module (SQL + shell comment stripping, whitespace
  collapse, lowercasing).
- Policy engine with five default rules (exfiltration→DENY,
  credential→DENY, destructive→REQUIRE_APPROVAL, reversible→ALLOW,
  read-only→ALLOW).
- Append-only JSONL decision ledger with SHA-256 Merkle-Damgård hash
  chain and `verify_chain()` integrity check.
- CLI: `toolguard check` and `toolguard verify-ledger`.
- Python API: `from toolguard.gateway import evaluate`.
- PocketOS demo reproducing the "agent tries DROP TABLE / rm -rf" incident.
- Docker support.

[0.2.0]: https://github.com/toolguard/toolguard/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/toolguard/toolguard/releases/tag/v0.1.0

[1.3.0]: https://github.com/ptimizeroracle/toolguard/compare/v1.2.0...v1.3.0
[1.2.0]: https://github.com/ptimizeroracle/toolguard/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/ptimizeroracle/toolguard/compare/v1.0.1...v1.1.0
[1.0.1]: https://github.com/ptimizeroracle/toolguard/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/ptimizeroracle/toolguard/compare/v0.2.0...v1.0.0
[0.2.0]: https://github.com/ptimizeroracle/toolguard/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/ptimizeroracle/toolguard/releases/tag/v0.1.0
