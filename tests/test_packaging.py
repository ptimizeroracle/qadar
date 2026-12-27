"""Packaging, build-system, FFI contract, and OIDC release workflow tests.

Stdlib-only (plus ``tomli`` on Python < 3.11) contract assertions verifying
unified ``maturin`` mixed Python+Rust packaging, ``qadar-core/Cargo.toml``
safety/profile invariants, PEP 561 typing assets, CI/release workflow
hardening, ``README.md`` install docs, and runtime native kernel imports.
"""

from __future__ import annotations

import importlib
import json
import re
from pathlib import Path
from typing import Any

try:
    import tomllib  # type: ignore[import-not-found]
except ImportError:
    import tomli as tomllib  # type: ignore[no-redef]

REPO_ROOT = Path(__file__).resolve().parent.parent
PYPROJECT_PATH = REPO_ROOT / "pyproject.toml"
CARGO_TOML_PATH = REPO_ROOT / "qadar-core" / "Cargo.toml"
CARGO_LOCK_PATH = REPO_ROOT / "qadar-core" / "Cargo.lock"
LEGACY_CORE_PYPROJECT = REPO_ROOT / "qadar-core" / "pyproject.toml"
CORE_README_PATH = REPO_ROOT / "qadar-core" / "README.md"
WHEEL_DATA_SHIM = REPO_ROOT / "qadar-core" / "wheel_data" / "purelib" / "qadar_core.py"
PY_TYPED_PATH = REPO_ROOT / "qadar" / "py.typed"
PYI_STUB_PATH = REPO_ROOT / "qadar" / "qadar_core.pyi"
NATIVE_BRIDGE_PATH = REPO_ROOT / "qadar" / "_native.py"
WASM_BUILD_SCRIPT = REPO_ROOT / "wasm-sdk" / "scripts" / "build.mjs"
CI_WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "ci.yml"
RELEASE_WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "release.yml"
README_PATH = REPO_ROOT / "README.md"

EXPECTED_CORE_FUNCTIONS = (
    "evaluate_trace_json",
    "keygen",
    "payload_challenge_b64url_py",
    "sign_attestation_json",
    "sign_key_set_json",
    "sign_receipt_json",
    "verify_action_json",
    "verify_attestation_json",
    "verify_oidc_jwt_json",
    "verify_receipt_json",
    "verify_signed_key_set_json",
    "verify_webauthn_json",
)


def _load_toml(path: Path) -> dict[str, Any]:
    with path.open("rb") as fh:
        data: dict[str, Any] = tomllib.load(fh)
    return data


def _extract_yaml_jobs(text: str) -> dict[str, str]:
    """Extract top-level ``jobs:`` blocks from a GitHub Actions workflow without PyYAML."""
    lines = text.splitlines()
    jobs_idx: int | None = None
    for idx, line in enumerate(lines):
        if line == "jobs:":
            jobs_idx = idx
            break
    assert jobs_idx is not None, "Workflow is missing top-level 'jobs:' section"

    jobs: dict[str, list[str]] = {}
    current_job: str | None = None
    for line in lines[jobs_idx + 1 :]:
        if line and not line.startswith(" ") and not line.startswith("#"):
            break
        match = re.match(r"^  ([A-Za-z0-9_-]+):\s*$", line)
        if match:
            current_job = match.group(1)
            jobs[current_job] = []
            continue
        if current_job is not None:
            jobs[current_job].append(line)

    return {name: "\n".join(body) for name, body in jobs.items()}


def test_root_pyproject_uses_unified_maturin_config() -> None:
    raw = PYPROJECT_PATH.read_text(encoding="utf-8")
    data = _load_toml(PYPROJECT_PATH)

    build_system = data["build-system"]
    assert build_system["build-backend"] == "maturin"
    assert any(req.startswith("maturin>=1.9.4,<2.0") for req in build_system["requires"])

    assert data["project"]["name"] == "qadar"
    assert data["project"]["version"] == "0.3.0"
    assert "setuptools" not in data.get("tool", {})

    maturin = data["tool"]["maturin"]
    assert maturin["manifest-path"] == "qadar-core/Cargo.toml"
    assert maturin["module-name"] == "qadar.qadar_core"
    assert maturin["extension-layout"] == "in-package"
    assert maturin["bindings"] == "pyo3"
    assert maturin["data"] == "qadar-core/wheel_data"

    features = maturin["features"]
    assert "pyo3/abi3-py39" in features
    assert sum(1 for f in features if "abi3-py" in f) == 1
    assert "extension-module" not in raw
    assert "catch-unwind" not in raw


def test_competing_qadar_core_pyproject_removed() -> None:
    assert not LEGACY_CORE_PYPROJECT.exists(), "qadar-core/pyproject.toml must be deleted"


def test_cargo_toml_safety_profiles_and_wasm_getrandom() -> None:
    raw = CARGO_TOML_PATH.read_text(encoding="utf-8")
    data = _load_toml(CARGO_TOML_PATH)

    assert data["lints"]["rust"]["unsafe_code"] == "forbid"
    assert data["profile"]["release"]["panic"] == "unwind"

    wasm_profile = data["profile"]["wasm-release"]
    assert wasm_profile["strip"] == "debuginfo"
    assert wasm_profile["codegen-units"] == 1
    assert wasm_profile["panic"] == "abort"

    assert "getrandom" not in data["dependencies"]
    wasm_target_key = 'cfg(all(target_arch = "wasm32", target_os = "unknown"))'
    wasm_deps = data["target"][wasm_target_key]["dependencies"]
    assert "getrandom" in wasm_deps
    assert wasm_deps["getrandom"]["version"] == "0.2"
    assert "js" in wasm_deps["getrandom"]["features"]

    assert "extension-module" not in raw
    assert "catch-unwind" not in raw


def test_pep561_py_typed_and_stub_declare_all_pyo3_symbols() -> None:
    assert PY_TYPED_PATH.is_file(), "qadar/py.typed marker is required for PEP 561"
    assert PYI_STUB_PATH.is_file(), "qadar/qadar_core.pyi stub is required"

    stub_text = PYI_STUB_PATH.read_text(encoding="utf-8")
    assert "__version__: str" in stub_text
    for fn_name in EXPECTED_CORE_FUNCTIONS:
        pattern = rf"^def {re.escape(fn_name)}\("
        assert re.search(pattern, stub_text, re.MULTILINE), f"Missing stub for {fn_name}"


def test_purelib_shim_and_native_bridge_export_all_symbols() -> None:
    assert WHEEL_DATA_SHIM.is_file()
    assert NATIVE_BRIDGE_PATH.is_file()

    shim_text = WHEEL_DATA_SHIM.read_text(encoding="utf-8")
    assert "qadar._native" in shim_text
    assert "__version__" in shim_text
    for fn_name in EXPECTED_CORE_FUNCTIONS:
        assert fn_name in shim_text, f"qadar_core.py purelib shim missing {fn_name}"

    for module_name in ("checker.py", "pca.py", "cli.py", "webauthn.py"):
        src = (REPO_ROOT / "qadar" / module_name).read_text(encoding="utf-8")
        assert "from qadar import _native as qadar_core" in src
        assert "\nimport qadar_core\n" not in src


def test_wasm_build_script_uses_wasm_release_profile_locked() -> None:
    script = WASM_BUILD_SCRIPT.read_text(encoding="utf-8")
    assert '"--profile"' in script
    assert '"wasm-release"' in script
    assert '"--locked"' in script
    assert '"wasm32-unknown-unknown"' in script
    assert "wasm-release" in script
    assert "Cargo.lock" in script
    assert '"--version"' in script
    assert "wasm-bindgen" in script
    assert script.index('"--version"') < script.index('"--target"')


def test_cargo_toml_kani_default_unwind_and_exact_wasm_bindgen_pin() -> None:
    cargo_data = _load_toml(CARGO_TOML_PATH)
    lock_data = _load_toml(CARGO_LOCK_PATH)

    kani_flags = cargo_data["package"]["metadata"]["kani"]["flags"]
    assert kani_flags["default-unwind"] == "1"

    locked_wb = [pkg["version"] for pkg in lock_data["package"] if pkg["name"] == "wasm-bindgen"]
    assert len(locked_wb) == 1
    assert cargo_data["dependencies"]["wasm-bindgen"]["version"] == f"={locked_wb[0]}"

    assert cargo_data["dependencies"]["subtle"] == "2"
    locked_subtle = [pkg["version"] for pkg in lock_data["package"] if pkg["name"] == "subtle"]
    assert locked_subtle == ["2.6.1"]

    build_rs = (REPO_ROOT / "qadar-core" / "build.rs").read_text(encoding="utf-8")
    assert "cfg(kani)" in build_rs
    assert "cfg(vacuity_probe)" in build_rs


def test_ci_wasm_job_derives_wasm_bindgen_version_from_lockfile() -> None:
    ci_text = CI_WORKFLOW_PATH.read_text(encoding="utf-8")
    jobs = _extract_yaml_jobs(ci_text)

    wasm_job = jobs["wasm-core"]
    assert "--version 0.2.130" not in wasm_job
    assert "cargo metadata" in wasm_job
    assert "--format-version 1" in wasm_job
    assert "--locked" in wasm_job
    assert 'wasm-bindgen-cli --version "$WB"' in wasm_job


def test_ci_kani_job_enforces_cover_and_non_vacuity_gate() -> None:
    ci_text = CI_WORKFLOW_PATH.read_text(encoding="utf-8")
    assert "--no-unwinding-checks" not in ci_text
    assert "--no-default-checks" not in ci_text

    jobs = _extract_yaml_jobs(ci_text)
    kani_job = jobs["kani"]
    assert "--output-format terse" not in kani_job
    assert "scripts/kani_gate.py verify " in kani_job
    assert "scripts/kani_gate.py verify-vacuity " in kani_job
    assert 'RUSTFLAGS="--cfg vacuity_probe"' in kani_job
    assert (REPO_ROOT / "scripts" / "kani_gate.py").is_file()

    # All 5 Kani harnesses must embed the compile-gated KaPilot vacuity probe.
    proofs_rs = (REPO_ROOT / "qadar-core" / "src" / "proofs" / "mod.rs").read_text(encoding="utf-8")
    assert len(re.findall(r"^\s*#\[kani::proof\]\s*$", proofs_rs, re.MULTILINE)) == 5
    assert len(re.findall(r"^\s*#\[cfg\(vacuity_probe\)\]\s*$", proofs_rs, re.MULTILINE)) == 5
    assert len(re.findall(r"^\s*assert!\(false\);\s*$", proofs_rs, re.MULTILINE)) == 5

    # Proof #5 wording across code and docs must accurately describe Class 1
    # code-to-recurrence faithfulness + zero stale state paired with Proof #1 (k <= 6).
    for rel_path in (
        "qadar-core/src/proofs/mod.rs",
        "qadar-core/src/temporal.rs",
        "README.md",
        "docs/launch/blog-post.md",
        "docs/launch/launch-kit.md",
    ):
        text = (REPO_ROOT / rel_path).read_text(encoding="utf-8")
        assert "code-to-recurrence" in text, f"{rel_path} must describe Proof #5 honestly"
        assert "\u2200 k \u2208 \u2115" not in text, f"{rel_path} must not overstate Proof #5"
        assert "Removes the bounded `k <= 6` horizon limit" not in text


def test_ci_workflow_builds_single_wheel_and_avoids_legacy_core_install() -> None:
    ci_text = CI_WORKFLOW_PATH.read_text(encoding="utf-8")
    jobs = _extract_yaml_jobs(ci_text)

    assert "pip install ./qadar-core" not in ci_text
    assert "typecheck" in jobs
    assert "pip install -e" not in jobs["typecheck"]
    assert "mypy --config-file pyproject.toml qadar" in jobs["typecheck"]

    assert "test" in jobs
    assert "maturin build" in jobs["test"]
    assert "RUNNER_TEMP" in jobs["test"]
    assert "tomli" in jobs["test"]
    assert '"3.13"' in jobs["test"]

    uses_refs = re.findall(r"^\s*-?\s*uses:\s*([^\s#]+)", ci_text, re.MULTILINE)
    assert uses_refs, "ci.yml must declare GitHub Actions uses: entries"
    for ref in uses_refs:
        assert re.search(r"@[0-9a-f]{40}$", ref), f"ci.yml action not SHA-pinned: {ref}"


def test_release_workflow_enforces_multi_os_abi3_and_scoped_oidc() -> None:
    assert RELEASE_WORKFLOW_PATH.is_file(), ".github/workflows/release.yml must exist"
    rel_text = RELEASE_WORKFLOW_PATH.read_text(encoding="utf-8")
    jobs = _extract_yaml_jobs(rel_text)

    # Triggered on v* tags and workflow-level least privilege.
    header = rel_text.split("\njobs:", 1)[0]
    assert '"v*"' in header or "'v*'" in header
    assert "id-token: write" not in header, "Workflow root must NOT grant id-token: write"

    # Zero static PyPI tokens anywhere in release.yml.
    for forbidden in ("PYPI_API_TOKEN", "TWINE_PASSWORD", "password:"):
        assert forbidden not in rel_text, f"Forbidden static credential reference: {forbidden}"

    # Only the dedicated publish job may grant id-token: write.
    assert "publish" in jobs
    id_token_jobs = [name for name, body in jobs.items() if "id-token: write" in body]
    assert id_token_jobs == ["publish"], f"Expected only publish, got: {id_token_jobs}"

    publish_job = jobs["publish"]
    assert "environment:" in publish_job
    assert "pypi" in publish_job
    assert "pypa/gh-action-pypi-publish" in publish_job

    # Multi-OS abi3 matrix, GNU_STACK check (pipefail-safe), sdist, and out-of-tree smoke tests.
    assert "PyO3/maturin-action" in rel_text
    assert "maturin-version:" in rel_text
    assert "--compatibility pypi" in rel_text
    assert "manylinux" in rel_text
    assert "GNU_STACK" in rel_text
    assert 'readelf -lW "$so" | grep' not in rel_text
    assert 'readelf_out="$(readelf -lW "$so")"' in rel_text
    assert "x86_64-unknown-linux-gnu" in rel_text
    assert "aarch64-unknown-linux-gnu" in rel_text
    assert "aarch64-apple-darwin" in rel_text
    assert "x86_64-apple-darwin" in rel_text
    assert "x86_64-pc-windows-msvc" in rel_text
    assert "command: sdist" in rel_text
    assert "RUNNER_TEMP" in rel_text
    assert '"3.10"' in rel_text and '"3.12"' in rel_text and '"3.13"' in rel_text

    uses_refs = re.findall(r"^\s*-?\s*uses:\s*([^\s#]+)", rel_text, re.MULTILINE)
    assert uses_refs, "release.yml must declare GitHub Actions uses: entries"
    for ref in uses_refs:
        assert re.search(r"@[0-9a-f]{40}$", ref), f"release.yml action not SHA-pinned: {ref}"

    # Verify site.ENABLE_USER_SITE guard and targeted SQLite ON CONFLICT upsert.
    assert "ENABLE_USER_SITE" in NATIVE_BRIDGE_PATH.read_text(encoding="utf-8")
    store_src = (REPO_ROOT / "qadar" / "store.py").read_text(encoding="utf-8")
    assert "ON CONFLICT(issuer, nonce) DO NOTHING" in store_src
    assert "INSERT OR IGNORE" not in store_src


def test_readme_documents_install_commands() -> None:
    readme = README_PATH.read_text(encoding="utf-8")
    assert "## Install" in readme
    assert "pip install qadar" in readme
    assert "maturin" in readme
    assert "wasm-sdk" in readme

    core_readme = CORE_README_PATH.read_text(encoding="utf-8")
    assert "target/wheels/qadar_core-*.whl" not in core_readme
    assert "maturin build --release --locked" in core_readme


def test_runtime_imports_and_native_kernel_parity() -> None:
    qadar = importlib.import_module("qadar")
    native = importlib.import_module("qadar._native")
    in_pkg_core = importlib.import_module("qadar.qadar_core")
    top_core = importlib.import_module("qadar_core")

    assert qadar.__version__ == "0.3.0"
    assert native.__version__ == "0.3.0"
    assert in_pkg_core.__version__ == "0.3.0"
    assert top_core.__version__ == "0.3.0"

    for fn_name in EXPECTED_CORE_FUNCTIONS:
        assert callable(getattr(native, fn_name)), f"qadar._native missing {fn_name}"
        assert callable(getattr(in_pkg_core, fn_name)), f"qadar.qadar_core missing {fn_name}"
        assert callable(getattr(top_core, fn_name)), f"qadar_core missing {fn_name}"

    sk_hex, pk_hex = native.keygen()
    assert len(sk_hex) == 64
    assert len(pk_hex) == 64

    payload = json.dumps(
        {
            "action_hash": "",
            "entity_key": "packaging-smoke",
            "exp": 1_900_000_000,
            "issuer": "ci-runner",
            "nonce": "pkg-nonce-1",
            "predicate": "tests_passed",
            "run_id": "pkg-run-1",
            "seq": 1,
            "state_hash": "sha256:abc",
            "status": "ok",
        }
    )
    signed = top_core.sign_attestation_json(sk_hex, payload)
    verdict = json.loads(in_pkg_core.verify_attestation_json(signed, pk_hex, 1_765_000_000))
    assert verdict == {"valid": True, "error": None}
