# Changelog

All notable changes to ToolGuard are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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

[1.0.0]: https://github.com/toolguard/toolguard/compare/v0.2.0...v1.0.0
[0.2.0]: https://github.com/toolguard/toolguard/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/toolguard/toolguard/releases/tag/v0.1.0
