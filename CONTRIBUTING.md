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

# Install OPA (required for the differential Rego test gate)
curl -sL https://openpolicyagent.org/downloads/latest/opa_linux_amd64_static \
  -o /usr/local/bin/opa
chmod +x /usr/local/bin/opa
opa version

# Run the test suite
python3 -m pytest -q

# Run with coverage
python3 -m pytest --cov=toolguard --cov-report=term-missing
```

ToolGuard requires Python 3.10+ and OPA (for the Rego policy tests).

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

## Semantic Versioning

ToolGuard follows [Semantic Versioning 2.0.0](https://semver.org/).

| Change | Version bump | Example |
|--------|-------------|---------|
| Bug fix (backward-compatible) | PATCH | `1.0.0` → `1.0.1` |
| New feature (backward-compatible) | MINOR | `1.0.0` → `1.1.0` |
| Breaking change to API or behavior | MAJOR | `1.0.0` → `2.0.0` |

Breaking changes include:
- Removing or renaming a public symbol (class, function, protocol).
- Changing the return type or exception semantics of a public method.
- Changing the shape of the `Decision` or `RiskClass` API.
- Changing the default policy or approval behavior in a way that
  callers would observe.

Additions to the corpus (new adversarial entries) and internal
refactoring are **never** breaking changes.

### Release Process

1. Create a branch `release/x.y.z`.
2. Update the version in `toolguard/__init__.py` and `pyproject.toml`.
3. Update `CHANGELOG.md` with all changes since the last tag.
4. Open a PR and ensure CI passes (including security-corpus gate).
5. Merge to `main`, then tag:

```bash
git checkout main
git pull
git tag -a v1.0.0 -m "ToolGuard v1.0.0"
git push origin v1.0.0
```

6. The `release.yml` workflow triggers on the tag, building and
   publishing to PyPI via trusted publishing (OIDC).

## Branch Protection

The `main` branch is protected:

- **Require CI to pass**: The `lint`, `typecheck`, `test` (all matrix
  versions), `security-corpus`, `pip-audit`, and `bandit` jobs must
  all be green before merging.
- **Require a pull request**: Direct pushes to `main` are blocked.
  All changes flow through PRs.
- **Require review**: At least one approving review is required.
- **Linear history**: Merge commits or squash merges only; no fast-forward
  merges that lose the PR context.
- **Signed commits**: Recommended but not enforced.

These rules are enforced via GitHub branch protection settings on the
repository. If you need to set them up:

```
Settings → Branches → Add rule → Branch name pattern: main
  ☑ Require a pull request before merging
  ☑ Require approvals (1)
  ☑ Require status checks to pass before merging
    - lint
    - typecheck
    - test (3.10)
    - test (3.11)
    - test (3.12)
    - security-corpus
    - pip-audit
    - bandit
  ☑ Require conversation resolution before merging
```

## License

By contributing, you agree that your contributions will be licensed
under the Apache License 2.0.
