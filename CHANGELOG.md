# Changelog

All notable changes to ToolGuard are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
