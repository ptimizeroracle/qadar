# Contributing to Qadar

Thank you for your interest in contributing to **Qadar**. We value small,
focused, well-tested pull requests that preserve fail-closed security
invariants.

## Local Development Setup

Prerequisites:
- Python `>= 3.10` (`3.10–3.13`)
- Rust `>= 1.83` (`clippy`, `rustfmt`, and `wasm32-unknown-unknown` target)
- `maturin>=1.9.4,<2.0`
- Node.js `>= 22` and `wasm-bindgen-cli` matching `qadar-core/Cargo.lock` (for `wasm-sdk/`)

```bash
# Build and install the unified Python + Rust extension locally
pip install "maturin>=1.9.4,<2.0" "pytest>=8.0" "pytest-cov>=5.0" "hypothesis>=6.100" "ruff==0.16.0" "mypy>=1.10"
maturin develop --release

# Run all verification suites
cargo test --locked --manifest-path qadar-core/Cargo.toml
cargo clippy --locked --manifest-path qadar-core/Cargo.toml --all-targets -- -D warnings
cargo clippy --locked --manifest-path qadar-core/Cargo.toml --target wasm32-unknown-unknown --no-default-features --features wasm -- -D warnings
ruff check . && ruff format --check .
mypy --config-file pyproject.toml qadar
pytest --cov=qadar --cov-fail-under=75 -q

# Build and test the zero-dependency Node.js WASM SDK
cd wasm-sdk && npm run build && npm test
```

## Formal Verification (Kani)

If your PR modifies `qadar-core/src/temporal.rs`, `qadar-core/src/verify.rs`, or
`qadar-core/src/proofs/mod.rs`, verify both normal proofs and the KaPilot
vacuity gate (or confirm the `Kani formal verification` CI job passes):

```bash
cargo kani --manifest-path qadar-core/Cargo.toml | tee /tmp/kani.log
python3 scripts/kani_gate.py verify /tmp/kani.log
RUSTFLAGS="--cfg vacuity_probe" cargo kani --manifest-path qadar-core/Cargo.toml | tee /tmp/kani-vacuity.log || true
python3 scripts/kani_gate.py verify-vacuity /tmp/kani-vacuity.log --kani-exit-code 1
```

## Pull Request Guidelines

- Keep `qadar-core` strictly `#![forbid(unsafe_code)]`.
- Use [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `security:`, `docs:`, `test:`, `chore:`).
- Include negative/adversarial regression tests for any security, parsing, or temporal fix.
- Update `docs/SPEC.md` whenever wire-format fields, admission codes, or verification rules change.

## Security Issues

Do not open public issues or PRs for unpatched vulnerabilities. Follow [SECURITY.md](SECURITY.md).
