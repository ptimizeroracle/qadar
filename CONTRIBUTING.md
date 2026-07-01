# Contributing to ToolGuard

Thank you for your interest in contributing. ToolGuard is an
open-source governance sidecar for AI agent tool-calls. This document
describes how to set up, test, and submit changes.

## Development Setup

```bash
# Clone and install
git clone https://github.com/toolguard/toolguard.git
cd toolguard
pip install -e ".[dev,mcp]"

# Run the test suite
python3 -m pytest -q

# Run with coverage
python3 -m pytest --cov=toolguard --cov-report=term-missing
```

ToolGuard requires Python 3.10+.

## Code Style

- Follow PEP 8.
- Use type hints on all public functions and methods.
- Use `from __future__ import annotations` in all Python files.
- Comments explain *why*, not *what*. The code says what.
- No employer names, enterprise markers, or proprietary references
  anywhere in the repository.

## Testing

ToolGuard practices test-driven development. Every change starts with
a failing test that specifies the desired behavior.

### Before Writing a Test

1. State the specific regression or behavior the test catches.
2. Confirm the test is not tautological (asserting on mock return
   values, testing framework behavior, etc.).
3. Check that no existing test already covers the same code path.

### Running Tests

```bash
# Full suite
python3 -m pytest -q

# Single file
python3 -m pytest tests/test_risk.py -q

# With verbose output
python3 -m pytest -v --tb=short
```

### Test Organization

```
tests/
├── test_normalize.py       # Multi-schema parsing and argument normalization
├── test_risk.py            # Risk classification (all five classes)
├── test_policy.py          # Policy rule evaluation (built-in)
├── test_ledger.py          # Hash-chained ledger (append, verify, tamper)
├── test_gateway.py         # evaluate() entry point
├── test_guard.py           # Guard class (plugins, approval path)
├── test_failclosed.py      # Fail-closed guarantee (edge cases)
├── test_adversarial.py     # Adversarial normalization inputs
├── test_schema_variants.py # Multi-schema recognition
├── test_redteam.py         # Red-team corpus (DROP, rm -rf, etc.)
├── test_property.py        # Property-based tests (Hypothesis)
├── test_differential.py    # Builtin vs Rego equivalence
├── test_cli.py             # CLI (check, serve, verify-ledger)
├── test_cli_approval.py    # CLI approval broker
├── test_webhook.py         # Webhook approval broker
├── test_openai_agents.py   # OpenAI Agents SDK integration
├── test_init.py            # Package exports
├── mcp/
│   ├── _fake_upstream.py   # Fake upstream MCP server for tests
│   └── test_proxy.py       # MCP proxy tests
└── data/
    └── redteam_corpus.py   # Red-team test corpus
```

## Pull Request Process

1. Open an issue describing the change you want to make.
2. Fork the repository, create a feature branch.
3. Write tests first (RED → GREEN → REFACTOR).
4. Ensure `python3 -m pytest -q` passes.
5. Ensure existing tests are not broken (no regressions).
6. Open a pull request. In the description, include:
   - What the change does
   - Why it's needed
   - How you tested it
   - Any breaking changes or migration notes

## Commit Conventions

Use [Conventional Commits](https://www.conventionalcommits.org/):

```
feat: add Cedar policy engine support
fix: handle unicode whitespace in shell normalization
refactor: extract risk patterns into data module
test: add property-based tests for ledger chain
docs: update comparison table in README
```

## Architecture

ToolGuard follows a deep-module design (per Ousterhout's *A Philosophy
of Software Design*). The caller sees one method:

```python
decision = await guard.evaluate(tool_call)
```

Five internal modules — normalize, risk, policy, approval, ledger —
are hidden behind that interface. Changes to any module should not
require callers to update their code.

## License

By contributing, you agree that your contributions will be licensed
under the Apache License 2.0.
